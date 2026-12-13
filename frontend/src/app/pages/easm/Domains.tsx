import { useMemo, useState } from "react";
import { useSearchParams, useNavigate } from "react-router-dom";
import { PageHeader, Tabs, DataTable, SearchInput, Modal, Field, Seg, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED } from "../../data/core";
import {
  useColl, dnsSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, subdomainsSlice, asnPrefixes, isRemote, easmFetch, logEa, daysLeft, targetsSlice, scopeOverlap,
  type EaDomain, type EaSubdomain, type EaDns, type EaTakeover, type AttributionCandidate, type EaIdentity, type LeakedCred, type ReconEvent, type Attribution,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { Sev, Cell, ESelect, EaMenu, CopyMenu, ChipX, LobTag, agoShort, dateShort, fmtN, Brand, vendorOf } from "./common";
import { setTakeoverState, decideCandidate, addTarget } from "./actions";

type Tab = "domains" | "subdomains" | "dns" | "takeover" | "attribution" | "recon" | "identities" | "asn";
const ATTR_TONE: Record<Attribution, string> = { owned: "live", "third-party": "info", "out-of-scope": "", unverified: "demo" };
const AttrPill = ({ a }: { a: Attribution }) => <span className={`ea-pill ${ATTR_TONE[a]}`}>{a.replace("-", " ")}</span>;

export function DomainsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "domains";
  const domains = useColl("domains").rows;
  const subs = useColl("subdomains").rows;
  const takeovers = useColl("takeovers").rows;
  const dns = dnsSlice.use();
  const cands = candidatesSlice.use();
  const recon = reconSlice.use();
  const ids = identitiesSlice.use();
  const leaked = leakedSlice.use();
  return (
    <EaFrame wide>
      <PageHeader title="Domains & attribution" crumbs={[{ label: "External ASM", to: "/easm" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "domains" ? {} : { tab: t })} tabs={[
        { value: "domains", label: "Domains", count: domains.length },
        { value: "subdomains", label: "Sub-domains", count: subs.length },
        { value: "dns", label: "DNS records", count: dns.length },
        { value: "takeover", label: "Takeover risk", count: takeovers.filter((t) => t.state === "open").length },
        { value: "attribution", label: "Attribution review", count: cands.filter((c) => c.status === "pending").length },
        { value: "recon", label: "Recon intelligence", count: recon.length },
        { value: "identities", label: "Identities & leaks", count: ids.length + leaked.length },
        { value: "asn", label: "ASN & whois" },
      ]} />
      {tab === "domains" && <DomainsTab />}
      {tab === "subdomains" && <SubdomainsTab />}
      {tab === "dns" && <DnsTab />}
      {tab === "takeover" && <TakeoverTab />}
      {tab === "attribution" && <AttributionTab />}
      {tab === "recon" && <ReconTab />}
      {tab === "identities" && <IdentitiesTab />}
      {tab === "asn" && <AsnTab />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- domains */
function DomainsTab() {
  const toast = useToast();
  const nav = useNavigate();
  const dC = useColl("domains");
  const subs = useColl("subdomains").rows;
  const takeovers = useColl("takeovers").rows;
  const [q, setQ] = useState("");
  const [who, setWho] = useState<{ d: EaDomain; text: string } | null>(null);
  const rows = dC.rows.filter((d) => !q || `${d.domain} ${d.registrar}`.toLowerCase().includes(q.toLowerCase()));
  const whois = async (d: EaDomain) => {
    if (isRemote()) { const r = await easmFetch<unknown>(`/whois?domain=${encodeURIComponent(d.domain)}`); if (!r.ok) return toast(r.error ?? "Lookup failed", "alert"); return setWho({ d, text: typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 2) }); }
    setWho({ d, text: [`Domain Name: ${d.domain.toUpperCase()}`, `Registrar: ${d.registrar}`, `Creation Date: ${d.created.slice(0, 10)}`, `Registry Expiry Date: ${d.expires.slice(0, 10)}`, ...d.status.map((s) => `Domain Status: ${s}`), ...d.nameservers.map((n) => `Name Server: ${n.toUpperCase()}`), `DNSSEC: ${d.dnssec ? "signedDelegation" : "unsigned"}`, "", "(RDAP response — demo sample)"].join("\n") });
  };
  const cols: Column<EaDomain>[] = [
    { key: "d", header: "Domain", sort: (d) => d.domain, render: (d) => <Cell sub={d.targetId ? "seed" : "discovered"} mono>{d.domain}</Cell>, width: 240 },
    { key: "reg", header: "Registrar", sort: (d) => d.registrar, render: (d) => <Cell>{d.registrar}</Cell> },
    { key: "exp", header: "Expires", sort: (d) => d.expires, render: (d) => { const n = daysLeft(d.expires); return <span className="row" style={{ gap: 6 }}><span className="small">{dateShort(d.expires)}</span><span className={`ea-pill ${n < 0 ? "bad" : n <= 30 ? "demo" : ""}`}>{n < 0 ? `expired ${-n}d` : `${n}d`}</span></span>; } },
    { key: "ns", header: "Name servers", render: (d) => <Cell title={d.nameservers.join(", ")} mono>{d.nameservers.join(", ") || "—"}</Cell>, width: 220 },
    { key: "sec", header: "DNSSEC", sort: (d) => Number(d.dnssec), render: (d) => <span className={`ea-pill ${d.dnssec ? "live" : "demo"}`}>{d.dnssec ? "signed" : "unsigned"}</span> },
    { key: "subs", header: "Sub-domains", align: "right", sort: (d) => subs.filter((s) => s.domainId === d.id).length, render: (d) => <span className="mono">{subs.filter((s) => s.domainId === d.id || s.host.endsWith("." + d.domain)).length}</span> },
    { key: "to", header: "Takeover", align: "right", render: (d) => { const n = takeovers.filter((t) => t.state === "open" && t.host.endsWith("." + d.domain)).length; return n ? <span className="ea-pill bad">{n}</span> : <span className="faint">0</span>; } },
    { key: "lob", header: "LOB", sort: (d) => d.lob, render: (d) => <LobTag id={d.lob || undefined} /> },
    { key: "act", header: "", width: 44, render: (d) => <EaMenu items={[
      { label: "Whois / RDAP", icon: "search", onClick: () => void whois(d) },
      { label: "Show sub-domains", icon: "globe", onClick: () => nav(`/easm/domains?tab=subdomains&q=${encodeURIComponent(d.domain)}`) },
      { label: "Show DNS records", icon: "list", onClick: () => nav(`/easm/domains?tab=dns&q=${encodeURIComponent(d.domain)}`) },
    ]} /> },
  ];
  const expiring = dC.rows.filter((d) => daysLeft(d.expires) <= 30);
  return (
    <>
      {expiring.length > 0 && <div className="callout warn"><Icon name="alert" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}><b>{expiring.length} domain{expiring.length === 1 ? "" : "s"} expired or expiring within 30 days:</b> {expiring.map((d) => d.domain).join(", ")}. A lapsed brand domain can be re-registered by anyone and used for phishing or to receive your mail.</div></div>}
      <div className="ea-filters"><SearchInput value={q} onChange={setQ} placeholder="Domain or registrar" />{dC.error && <span className="ea-pill bad" title={dC.error}>Load failed</span>}<span className="spacer" />
        <CopyMenu what="domains" rows={() => rows.map((d) => ({ domain: d.domain, registrar: d.registrar, created: d.created, expires: d.expires, nameservers: d.nameservers.join(" "), dnssec: d.dnssec }))} /></div>
      <DataTable rows={rows} columns={cols} rowKey={(d) => d.id} onRowClick={(d) => void whois(d)} initialSort={{ key: "exp", dir: "asc" }} />
      {who && <Modal open onClose={() => setWho(null)} title={`Whois · ${who.d.domain}`} size="wide"><pre className="ea-pre" style={{ maxHeight: 460 }}>{who.text}</pre></Modal>}
    </>
  );
}

/* ---------------------------------------------------------------- sub-domains */
function SubdomainsTab() {
  const toast = useToast();
  const [sp] = useSearchParams();
  const sC = useColl("subdomains");
  const domains = useColl("domains").rows;
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [attr, setAttr] = useState("");
  const [fresh, setFresh] = useState(false);
  const [live, setLive] = useState("");
  const dmap = new Map(domains.map((d) => [d.id, d.domain]));
  const rows = sC.rows.filter((s) => (!q || `${s.host} ${s.ips.join(" ")} ${s.cname ?? ""}`.toLowerCase().includes(q.toLowerCase())) && (!attr || s.attribution === attr)
    && (!fresh || Date.now() - new Date(s.firstSeen).getTime() < 7 * 864e5) && (!live || (live === "live" ? s.live : !s.live)));
  const setA = async (s: EaSubdomain, a: Attribution) => {
    if (isRemote()) { const r = await easmFetch("/attribution", { method: "POST", body: { host: s.host, attribution: a } }); if (!r.ok) return toast(r.error ?? "Failed", "alert"); }
    else subdomainsSlice.set((l) => l.map((x) => (x.id === s.id ? { ...x, attribution: a } : x)));
    logEa("Set attribution", `${s.host} → ${a}`); toast(`${s.host} marked ${a.replace("-", " ")}`, "check");
  };
  const cols: Column<EaSubdomain>[] = [
    { key: "h", header: "Sub-domain", sort: (s) => s.host, render: (s) => <Cell mono sub={dmap.get(s.domainId)}>{s.host}</Cell>, width: 280 },
    { key: "ip", header: "Resolves to", render: (s) => s.cname ? <Cell mono title={`CNAME ${s.cname}`} sub="CNAME">{s.cname}</Cell> : <Cell mono>{s.ips.join(", ") || "—"}</Cell>, width: 220 },
    { key: "src", header: "Sources", render: (s) => <span className="ea-chips">{s.source.map((x) => <span key={x} className="tag">{x}</span>)}</span> },
    { key: "live", header: "Live", sort: (s) => Number(s.live), render: (s) => <span className={`ea-pill ${s.live ? "live" : ""}`}>{s.live ? "live" : "no answer"}</span> },
    { key: "attr", header: "Attribution", sort: (s) => s.attribution, render: (s) => <AttrPill a={s.attribution} /> },
    { key: "first", header: "First seen", sort: (s) => s.firstSeen, render: (s) => <span className="row" style={{ gap: 6 }}><span className="small">{agoShort(s.firstSeen)}</span>{Date.now() - new Date(s.firstSeen).getTime() < 7 * 864e5 && <span className="ea-pill info">new</span>}</span> },
    { key: "act", header: "", width: 44, render: (s) => <EaMenu items={(["owned", "third-party", "out-of-scope", "unverified"] as Attribution[]).map((a) => ({ label: `Mark ${a.replace("-", " ")}`, icon: s.attribution === a ? "check" : "dot", onClick: () => void setA(s, a) }))} /> },
  ];
  return (
    <>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Host, IP or CNAME" />
        <ESelect value={attr} onChange={setAttr} placeholder="Any attribution" options={["owned", "third-party", "out-of-scope", "unverified"]} />
        <ESelect value={live} onChange={setLive} placeholder="Live + dead" options={[{ value: "live", label: "Live only" }, { value: "dead", label: "Not answering" }]} />
        <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={fresh} onChange={(e) => setFresh(e.target.checked)} />Newly added (7 days)</label>
        {(q || attr || fresh || live) && <ChipX label="Clear" onClear={() => { setQ(""); setAttr(""); setFresh(false); setLive(""); }} />}
        {sC.error && <span className="ea-pill bad" title={sC.error}>Load failed</span>}
        <span className="spacer" /><span className="small muted">{fmtN(rows.length)} shown</span>
        <CopyMenu what="sub-domains" rows={() => rows.map((s) => ({ host: s.host, ips: s.ips.join(" "), cname: s.cname ?? "", sources: s.source.join(" "), live: s.live, attribution: s.attribution, first_seen: s.firstSeen }))} />
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(s) => s.id} initialSort={{ key: "first", dir: "desc" }} />
    </>
  );
}

/* ---------------------------------------------------------------- DNS */
function DnsTab() {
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

/* ---------------------------------------------------------------- takeover */
function TakeoverTab() {
  const toast = useToast();
  const tC = useColl("takeovers");
  const [state, setState] = useState("open");
  const [ev, setEv] = useState<EaTakeover | null>(null);
  const rows = tC.rows.filter((t) => !state || t.state === state);
  const set = async (t: EaTakeover, s: EaTakeover["state"]) => { const r = await setTakeoverState(t.id, s); toast(r.message, r.ok ? "check" : "alert"); };
  const cols: Column<EaTakeover>[] = [
    { key: "sev", header: "Severity", sort: (t) => t.severity, render: (t) => <Sev s={t.severity} /> },
    { key: "h", header: "Sub-domain", sort: (t) => t.host, render: (t) => <Cell mono sub={<span className="mono">→ {t.cname}</span>} title={`${t.host} → ${t.cname}`}>{t.host}</Cell>, width: 330 },
    { key: "svc", header: "Service", sort: (t) => t.service, render: (t) => <Brand name={vendorOf(t.service) ?? t.service}>{t.service}</Brand> },
    { key: "fp", header: "Fingerprint", sort: (t) => t.fingerprint, render: (t) => <span className={`ea-pill ${t.fingerprint === "confirmed" ? "bad" : t.fingerprint === "likely" ? "demo" : ""}`}>{t.fingerprint}</span> },
    { key: "conf", header: "Confidence", render: (t) => <span className="small">{t.confidence}</span> },
    { key: "st", header: "State", sort: (t) => t.state, render: (t) => <span className={`ea-pill ${t.state === "open" ? "bad" : t.state === "resolved" ? "live" : ""}`}>{t.state}</span> },
    { key: "seen", header: "First seen", sort: (t) => t.firstSeen, render: (t) => <span className="small">{agoShort(t.firstSeen)}</span> },
    { key: "act", header: "", width: 44, render: (t) => <EaMenu items={[
      { label: "Show evidence", icon: "terminal", onClick: () => setEv(t) },
      { sep: true, label: "" },
      { label: "Acknowledge", icon: "eye", onClick: () => void set(t, "acknowledged"), disabled: t.state === "acknowledged" },
      { label: "Mark resolved", icon: "checkCircle", onClick: () => void set(t, "resolved"), disabled: t.state === "resolved" },
      { label: "Ignore", icon: "x", onClick: () => void set(t, "ignored"), disabled: t.state === "ignored" },
      { label: "Reopen", icon: "reset", onClick: () => void set(t, "open"), disabled: t.state === "open" },
    ]} /> },
  ];
  return (
    <>
      <div className="callout info"><Icon name="link" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>A dangling CNAME points at a third-party resource (cloud app, bucket, pages site) that no longer exists. Whoever claims that resource serves content on your sub-domain — with your cookies' scope and your brand. Remove the record or re-claim the resource.</div></div>
      <div className="ea-filters">
        <Seg size="sm" value={state || "all"} onChange={(v) => setState(v === "all" ? "" : v)} options={["open", "acknowledged", "resolved", "ignored", "all"].map((s) => ({ value: s, label: s === "all" ? "All" : s[0].toUpperCase() + s.slice(1) }))} />
        {tC.error && <span className="ea-pill bad" title={tC.error}>Load failed</span>}
        <span className="spacer" /><CopyMenu what="takeover candidates" rows={() => rows.map((t) => ({ host: t.host, cname: t.cname, service: t.service, fingerprint: t.fingerprint, severity: t.severity, state: t.state, evidence: t.evidence }))} />
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={setEv} initialSort={{ key: "sev", dir: "desc" }} empty={<div className="ea-empty-sm">No takeover candidates in this state.</div>} />
      {ev && <Modal open onClose={() => setEv(null)} title={`Takeover evidence · ${ev.host}`} footer={<><div className="spacer" /><button className="btn" onClick={() => setEv(null)}>Close</button>{ev.state !== "resolved" && <button className="btn primary" onClick={() => { void set(ev, "resolved"); setEv(null); }}>Mark resolved</button>}</>}>
        <div className="row wrap" style={{ gap: 8 }}><Sev s={ev.severity} /><span className="tag">{ev.service}</span><span className="ea-pill">{ev.fingerprint} · {ev.confidence} confidence</span></div>
        <pre className="ea-pre">{`${ev.host}.  CNAME  ${ev.cname}.\n\n${ev.evidence}`}</pre>
        <div className="small muted">Fix: delete the CNAME for {ev.host}, or create the {ev.service} resource named in it so nobody else can.</div>
      </Modal>}
    </>
  );
}

/* ---------------------------------------------------------------- attribution review */
function AttributionTab() {
  const toast = useToast();
  const cands = candidatesSlice.use();
  const [st, setSt] = useState<"pending" | "accepted" | "rejected" | "all">("pending");
  const rows = cands.filter((c) => st === "all" || c.status === st).sort((a, b) => b.confidence - a.confidence);
  const decide = async (c: AttributionCandidate, s: "accepted" | "rejected") => {
    const r = await decideCandidate(c.id, s);
    if (r.ok && s === "accepted" && !isRemote() && (c.kind === "domain" || c.kind === "netblock" || c.kind === "ip")) {
      const surface = "external";
      if (!scopeOverlap(c.value, surface, c.lob ?? "lob-it", targetsSlice.get()).covering.length) {
        const a = await addTarget({ label: `${c.value} (attribution)`, value: c.value, owner: "tapasvi@telecomsec.io", lob: c.lob ?? "lob-it", tags: ["attribution"], scheduleMinutes: 10080, maxIps: 1024, profile: "standard", surface, note: `Accepted from attribution review: ${c.reason}`, autoscan: false, confirmOverlap: true });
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
function ReconTab() {
  const recon = reconSlice.use();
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
function IdentitiesTab() {
  const toast = useToast();
  const ids = identitiesSlice.use();
  const leaked = leakedSlice.use();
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
function LeakImport({ onClose, onDone }: { onClose: () => void; onDone: (n: number) => void }) {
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
function AsnTab() {
  const toast = useToast();
  const targets = targetsSlice.use();
  const [asn, setAsn] = useState("AS64500");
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
    const r = await addTarget({ label: "", value: res!.asn, owner: "tapasvi@telecomsec.io", lob, tags: ["asn"], scheduleMinutes: 10080, maxIps: 4096, profile: "standard", surface: "external", note: "", autoscan: false, cidrs: pick, scan: [] });
    toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setPick([]);
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Announced prefixes</h3></div><div className="card-body col" style={{ gap: 12 }}>
        <div className="row wrap">
          <input className="input" style={{ maxWidth: 220 }} value={asn} onChange={(e) => setAsn(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void look(); }} placeholder="AS64500" aria-label="AS number" />
          <ESelect value={lob} onChange={setLob} options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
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
