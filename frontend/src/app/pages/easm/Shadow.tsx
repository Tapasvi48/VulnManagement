/**
 * Shadow IT & leaks: assets nobody has claimed (unattributed IPs, live sub-domains, unsanctioned cloud), subdomain
 * takeover risk, leaked credentials and identities. Remote reads GET /hosts?attribution=unverified, the takeovers,
 * sub-domains, leaked and identities collections; writes POST /attribution, POST /takeovers/{id},
 * POST /leaked/import. Recon leads moved to Discovery → Recon intelligence; the old ?tab=recon link redirects there.
 */
import { useMemo, useState } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, DataTable, FilterChip, SearchInput, Card, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { lobName, SEV_RANK, hostIdFor, type CloudResource, type LeakedCred, type EaSubdomain, type Attribution, type EaTakeover, type EaHost } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa, emptyNote } from "./store";
import { Cell, LobTag, EaMenu, CopyMenu, dateShort, cap, fmtN, Brand, RiskMeter, Sev, openEntity } from "./common";
import { setCloudSanctioned, setLeakedStatus, setAttribution, setTakeoverState } from "./actions";
import { IdentitiesTab, LeakImport } from "./intel";
import { bulkHostWrite, bulkMessage, writeAttribution } from "./drawers";
import { useEaGet, invalidate, StatStrip, Stat, Ago, EdrPill, InvPill, ipSortKey, type SrvHostRow, type Got } from "./inv";

type Tab = "shadow" | "takeovers" | "leaked" | "identities";
const ATTRS: Attribution[] = ["owned", "third-party", "out-of-scope"];
const ATTR_LABEL = (a: string) => cap(a.replace("-", " "));
type UnvData = { total: number; rows: SrvHostRow[] };

export function ShadowPage() {
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const ea = useEa();
  const remote = ea.mode === "remote";
  const raw = sp.get("tab");
  const unv = useEaGet<UnvData>(remote ? "/hosts?attribution=unverified&size=5000" : null, 60_000);
  if (raw === "recon") return <Navigate to="/easm/discovery?tab=recon" replace />;
  const tab = ((["shadow", "takeovers", "leaked", "identities"] as Tab[]).find((t) => t === raw) ?? "shadow") as Tab;
  const go = (t: Tab) => setSp(t === "shadow" ? {} : { tab: t });
  const unvIps = remote ? unv.data?.total ?? 0 : ea.hosts.filter((h) => h.surface === "external" && h.attribution === "unverified").length;
  const unclaimed = ea.subdomains.filter((s) => s.live && s.attribution === "unverified").length;
  const openTo = ea.takeovers.filter((t) => t.state === "open");
  const confirmed = openTo.filter((t) => t.fingerprint === "confirmed").length;
  const newLeaks = ea.leaked.filter((l) => (l.status ?? "new") === "new");
  const privIds = new Set(ea.identities.filter((i) => i.privileged).map((i) => i.value.toLowerCase()));
  const privLeaks = newLeaks.filter((l) => l.privileged || privIds.has(l.account.toLowerCase())).length;
  const unsanctioned = ea.cloud.filter((c) => !c.sanctioned).length;
  return (
    <EaFrame wide>
      <PageHeader title="Shadow IT & leaks" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Shadow IT" }]} />
      <StatStrip>
        <Stat label="Unattributed IPs" icon="cpu" value={fmtN(unvIps)} tone={unvIps ? "high" : undefined} sub="nobody has said who owns them" onClick={() => go("shadow")} active={tab === "shadow"} />
        <Stat label="Unclaimed live names" icon="globe" value={fmtN(unclaimed)} sub="sub-domains that answer" onClick={() => go("shadow")} />
        <Stat label="Takeover risk" icon="alert" value={fmtN(openTo.length)} tone={confirmed ? "crit" : openTo.length ? "high" : undefined} sub={`${fmtN(confirmed)} confirmed`} onClick={() => go("takeovers")} active={tab === "takeovers"} />
        <Stat label={remote ? "Leaked accounts" : "Leaked accounts to reset"} icon="key" value={fmtN(newLeaks.length)} tone={privLeaks ? "crit" : newLeaks.length ? "high" : undefined} sub={`${fmtN(privLeaks)} privileged`} onClick={() => go("leaked")} active={tab === "leaked"} />
        {(!remote || ea.cloud.length > 0) && <Stat label="Unsanctioned cloud" icon="cloud" value={fmtN(unsanctioned)} tone={unsanctioned ? "high" : undefined} sub="outside managed accounts" onClick={() => go("shadow")} />}
      </StatStrip>
      <Tabs value={tab} onChange={go} tabs={[
        { value: "shadow", label: "Unattributed assets", count: unvIps + unclaimed + unsanctioned },
        { value: "takeovers", label: "Takeover risk", count: openTo.length },
        { value: "leaked", label: "Leaked credentials", count: newLeaks.length },
        { value: "identities", label: "Identities", count: ea.identities.length },
      ]} />
      {tab === "shadow" && <ShadowIt unv={unv} />}
      {tab === "takeovers" && <Takeovers />}
      {tab === "leaked" && <Leaked />}
      {tab === "identities" && <IdentitiesTab />}
      <div className="ea-inv-note">Repositories, buckets, tenants and other recon leads are under <button className="ea-link" onClick={() => nav("/easm/discovery?tab=recon")}>Discovery, Recon intelligence</button>.</div>
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- unattributed */
interface UnvRow { id: string; ip: string; hostname: string; org: string; asn: string; country: string; risk: number; ports: number; firstSeen?: string; inv: "yes" | "no" | "unknown"; edr: string; host?: EaHost }
function ShadowIt({ unv }: { unv: Got<UnvData> }) {
  const ea = useEa();
  const remote = ea.mode === "remote";
  const toast = useToast();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [prov, setProv] = useState<string[]>([]);
  const [state, setState] = useState<string[]>(["unsanctioned"]);
  const hostByIp = useMemo(() => new Map(ea.hosts.filter((h) => h.surface === "external").map((h) => [h.ip, h])), [ea.hosts]);
  const openPorts = useMemo(() => { const m = new Map<string, number>(); for (const p of ea.ports) if (p.state === "open") m.set(p.hostId, (m.get(p.hostId) ?? 0) + 1); return m; }, [ea.ports]);
  const hosts: UnvRow[] = useMemo(() => remote
    ? (unv.data?.rows ?? []).map((r) => {
      const x = r as SrvHostRow & { hostname?: string; org?: string; asn?: string; country?: string; open_ports?: number; ports?: unknown[] };
      const h = hostByIp.get(r.ip);
      return { id: h?.id ?? hostIdFor(r.ip), ip: r.ip, hostname: x.hostname ?? "", org: x.org ?? "", asn: x.asn ?? "", country: x.country ?? "", risk: r.risk ?? 0, ports: x.open_ports ?? x.ports?.length ?? 0, firstSeen: r.first_seen, inv: r.asset ? "yes" : "no", edr: (r.asset?.edr_status || "unknown").toLowerCase(), host: h };
    })
    : ea.hosts.filter((h) => h.surface === "external" && h.attribution === "unverified").map((h) => ({ id: h.id, ip: h.ip, hostname: h.hostname, org: h.org, asn: h.asn, country: h.country, risk: h.risk, ports: openPorts.get(h.id) ?? 0, firstSeen: h.firstSeen, inv: "unknown" as const, edr: "unknown", host: h })),
  [remote, unv.data, ea.hosts, openPorts, hostByIp]);
  const ql = q.toLowerCase();
  const shownHosts = hosts.filter((h) => !q || `${h.ip} ${h.hostname} ${h.org} ${h.asn}`.toLowerCase().includes(ql));
  const mark = async (a: Attribution) => {
    const picked = new Set(sel);
    const list = shownHosts.filter((h) => picked.has(h.id)).map((h) => h.host ?? ({ id: h.id, ip: h.ip } as EaHost));
    setBusy(true);
    try {
      const r = await bulkHostWrite(list, writeAttribution(a));
      toast(bulkMessage("Attribution", r), r.failed.length ? "alert" : "check");
      invalidate("/hosts"); unv.reload();
      if (!r.failed.length) setSel([]);
    } finally { setBusy(false); }
  };
  const hCols: Column<UnvRow>[] = [
    { key: "ip", header: "IP address", sort: (h) => ipSortKey(h.ip), render: (h) => <Cell mono sub={h.hostname || "no PTR"}>{h.ip}</Cell>, width: 200 },
    { key: "r", header: "Risk", sort: (h) => h.risk, render: (h) => <RiskMeter v={h.risk} />, width: 110 },
    { key: "n", header: "Network", sort: (h) => h.org, render: (h) => <Cell sub={h.asn}>{h.org || "—"}</Cell> },
    { key: "c", header: "Country", sort: (h) => h.country, render: (h) => <span className="small">{h.country || "—"}</span> },
    { key: "p", header: "Open ports", sort: (h) => h.ports, render: (h) => <span className="mono small">{h.ports}</span> },
    { key: "inv", header: "Console", sort: (h) => h.inv, render: (h) => <span className="row" style={{ gap: 4 }}><InvPill s={h.inv} />{h.inv === "yes" && <EdrPill s={h.edr} />}</span>, hidden: !remote },
    { key: "f", header: "First seen", sort: (h) => h.firstSeen ?? "", render: (h) => <Ago at={h.firstSeen} /> },
  ];
  const cloud = ea.cloud.filter((c) => (!q || `${c.name} ${c.account} ${c.kind} ${c.issue ?? ""}`.toLowerCase().includes(ql))
    && (!prov.length || prov.includes(c.provider)) && (!state.length || state.includes(c.sanctioned ? "sanctioned" : "unsanctioned")));
  const unverified = ea.subdomains.filter((s) => s.live && (s.attribution === "unverified" || s.attribution === "third-party") && (!q || `${s.host} ${s.cname ?? ""}`.toLowerCase().includes(ql)));
  const cols: Column<CloudResource>[] = [
    { key: "r", header: "Risk", sort: (c) => c.risk, render: (c) => <RiskMeter v={c.risk} />, width: 110 },
    { key: "n", header: "Resource", sort: (c) => c.name, render: (c) => <Cell mono sub={`${c.kind} · ${c.region}`}>{c.name}</Cell>, width: 280 },
    { key: "p", header: "Provider", sort: (c) => c.provider, render: (c) => <Brand name={c.provider}>{c.provider}</Brand> },
    { key: "a", header: "Account / tenant", sort: (c) => c.account, render: (c) => <span className="mono small">{c.account}</span> },
    { key: "i", header: "Issue", render: (c) => <span className="small ellipsis" title={c.issue} style={{ maxWidth: 300, display: "inline-block" }}>{c.issue ?? <span className="faint">—</span>}</span> },
    { key: "s", header: "Status", sort: (c) => Number(c.sanctioned), render: (c) => <span className={`ea-pill ${c.sanctioned ? "live" : "demo"}`}>{c.sanctioned ? "Sanctioned" : "Unsanctioned"}</span> },
    { key: "lob", header: "LOB", sort: (c) => lobName(c.lob), render: (c) => <LobTag id={c.lob} /> },
    { key: "f", header: "First seen", sort: (c) => c.firstSeen, render: (c) => <Ago at={c.firstSeen} /> },
    { key: "x", header: "", width: 44, render: (c) => <EaMenu items={[
      { label: c.sanctioned ? "Mark unsanctioned" : "Mark sanctioned (known to IT)", icon: c.sanctioned ? "x" : "check", onClick: () => { const r = setCloudSanctioned(c.id, !c.sanctioned); toast(r.message, r.ok ? "check" : "alert"); } },
      { label: "Open in inventory", icon: "layers", onClick: () => openEntity("cloud", c.id) },
    ]} /> },
  ];
  const sCols: Column<EaSubdomain>[] = [
    { key: "h", header: "Live sub-domain", sort: (s) => s.host, render: (s) => <Cell mono sub={s.cname ? `CNAME ${s.cname}` : s.ips.join(", ")}>{s.host}</Cell>, width: 320 },
    { key: "src", header: "Found by", render: (s) => <span className="small muted">{s.source.join(", ")}</span> },
    { key: "a", header: "Attribution", sort: (s) => s.attribution, render: (s) => <span className={`ea-pill ${s.attribution === "unverified" ? "demo" : "info"}`}>{ATTR_LABEL(s.attribution)}</span> },
    { key: "f", header: "First seen", sort: (s) => s.firstSeen, render: (s) => <Ago at={s.firstSeen} /> },
    { key: "x", header: "", width: 44, render: (s) => <EaMenu items={ATTRS.map((a) => ({ label: `Mark ${ATTR_LABEL(a).toLowerCase()}`, icon: "dot", onClick: async () => { const r = await setAttribution("subdomain", s.host, a); toast(r.message, r.ok ? "check" : "alert"); } }))} /> },
  ];
  return (
    <>
      <div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="IP, name, network, account" style={{ width: 320 }} /></div>
      {sel.length > 0 && <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
        {ATTRS.map((a) => <button key={a} className={`btn sm ${a === "owned" ? "primary" : ""}`} disabled={busy} onClick={() => void mark(a)}>Mark {ATTR_LABEL(a).toLowerCase()}</button>)}
        <span className="spacer" />{busy && <span className="ea-pulse" />}<button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>}
      <Card title="IP addresses nobody has claimed" sub="Found inside a seed's range but not yet marked owned, third-party or out of scope">
        <DataTable rows={shownHosts} columns={hCols} rowKey={(h) => h.id} onRowClick={(h) => openEntity("ip", h.id)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "r", dir: "desc" }} pageSize={25} dense
          toolbar={<div className="ea-toolbar"><span className="small muted">{fmtN(shownHosts.length)} address(es)</span><span className="spacer" />
            <CopyMenu what="unattributed IPs" rows={() => shownHosts.map((h) => ({ ip: h.ip, hostname: h.hostname, org: h.org, asn: h.asn, country: h.country, risk: h.risk, open_ports: h.ports, console_inventory: h.inv, first_seen: h.firstSeen ?? "" }))} /></div>}
          empty={<div className="ea-empty-sm">{unv.error ? emptyNote({ error: unv.error }, "") : unv.loading ? "Loading…" : <><Icon name="checkCircle" size={16} /> Every address has an owner.</>}</div>} />
      </Card>
      <Card title="Names that answer but nobody owns" sub="Decide who owns each one; owned names are scanned on the parent seed's schedule">
        <DataTable rows={unverified} columns={sCols} rowKey={(s) => s.id} onRowClick={(s) => openEntity("subdomain", s.id)} initialSort={{ key: "f", dir: "desc" }} pageSize={10} dense empty={<div className="ea-empty-sm"><Icon name="checkCircle" size={16} /> Every live sub-domain has an owner.</div>} />
        {remote && <div className="ea-inv-note" style={{ padding: "6px 14px" }}>The server returns at most 500 sub-domains per request, so a very large estate may show only part of the list.</div>}
      </Card>
      {(!remote || ea.cloud.length > 0) && (
        <Card title="Cloud resources outside the CMDB" sub="Public endpoints attributed to the operator through certificates, DNS and account IDs">
          <DataTable rows={cloud} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => openEntity("cloud", c.id)} initialSort={{ key: "r", dir: "desc" }} pageSize={15} dense
            toolbar={<div className="ea-toolbar">
              <FilterChip label="Provider" options={[...new Set(ea.cloud.map((c) => c.provider))].map((p) => ({ value: p, label: p, count: ea.cloud.filter((c) => c.provider === p).length }))} selected={prov} onChange={setProv} />
              <FilterChip label="Status" options={[{ value: "unsanctioned", label: "Unsanctioned" }, { value: "sanctioned", label: "Sanctioned" }]} selected={state} onChange={setState} />
              <span className="spacer" /><CopyMenu what="cloud resources" rows={() => cloud.map((c) => ({ name: c.name, provider: c.provider, kind: c.kind, account: c.account, region: c.region, public: c.public, sanctioned: c.sanctioned, risk: c.risk, issue: c.issue ?? "", lob: lobName(c.lob), first_seen: c.firstSeen }))} /></div>}
            empty={<div className="ea-empty-sm">No cloud resources match.</div>} />
        </Card>
      )}
      {remote && !ea.cloud.length && <div className="ea-inv-note">The EASM server does not inventory cloud accounts. Cloud-hosted IPs still appear in the inventory with their provider.</div>}
    </>
  );
}

/* ---------------------------------------------------------------- takeovers */
const TO_STATES: EaTakeover["state"][] = ["open", "acknowledged", "resolved", "ignored"];
const toLabel = (s: EaTakeover["state"]) => (s === "open" ? "Reopen" : `Mark ${s}`);
function Takeovers() {
  const ea = useEa();
  const toast = useToast();
  const nav = useNavigate();
  const coll = ea.colls.takeovers;
  const [st, setSt] = useState<string[]>(["open"]);
  const [fp, setFp] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const rows = ea.takeovers.filter((t) => (!st.length || st.includes(t.state)) && (!fp.length || fp.includes(t.fingerprint)) && (!q || `${t.host} ${t.cname} ${t.service}`.toLowerCase().includes(q.toLowerCase())));
  const set = async (ids: string[], s: EaTakeover["state"]) => {
    setBusy(true);
    try {
      let ok = 0; let err = "";
      for (const id of ids) { const r = await setTakeoverState(id, s); if (r.ok) ok++; else err = r.message; }
      toast(err ? `${ok} updated; ${err}` : `${ok} takeover candidate(s) marked ${s}`, err ? "alert" : "check");
      setSel([]);
    } finally { setBusy(false); }
  };
  const subByHost = useMemo(() => new Map(ea.subdomains.map((s) => [s.host, s])), [ea.subdomains]);
  const cols: Column<EaTakeover>[] = [
    { key: "sev", header: "Severity", sort: (t) => SEV_RANK[t.severity], render: (t) => <Sev s={t.severity} />, width: 100 },
    { key: "h", header: "Name", sort: (t) => t.host, render: (t) => <Cell mono sub={`CNAME ${t.cname}`}>{t.host}</Cell>, width: 300 },
    { key: "svc", header: "Service", sort: (t) => t.service, render: (t) => <Brand name={t.service}>{t.service}</Brand> },
    { key: "fp", header: "Evidence", sort: (t) => t.fingerprint, render: (t) => <span className={`ea-pill ${t.fingerprint === "confirmed" ? "bad" : t.fingerprint === "likely" ? "demo" : ""}`}>{t.fingerprint === "dns-only" ? "DNS only" : cap(t.fingerprint)} · {t.confidence}</span> },
    { key: "st", header: "State", sort: (t) => t.state, render: (t) => <span className={`ea-pill ${t.state === "open" ? "demo" : t.state === "resolved" ? "live" : ""}`}>{cap(t.state)}</span> },
    { key: "f", header: "First seen", sort: (t) => t.firstSeen, render: (t) => <Ago at={t.firstSeen} /> },
    { key: "x", header: "", width: 44, render: (t) => { const s = subByHost.get(t.host); return <EaMenu items={[
      ...TO_STATES.filter((x) => x !== t.state).map((x) => ({ label: toLabel(x), icon: x === "resolved" ? "check" : x === "ignored" ? "x" : "dot", onClick: () => void set([t.id], x) })),
      ...(s ? [{ label: "Open the sub-domain", icon: "globe", onClick: () => openEntity("subdomain", s.id) }] : []),
    ]} />; } },
  ];
  const cur = open ? ea.takeovers.find((t) => t.id === open) : undefined;
  return (
    <>
      <div className="callout info"><Icon name="alert" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>A name whose CNAME points at a third-party service that no longer holds the resource can be claimed by anyone, who then serves content under your domain. Remove the dangling record or re-claim the resource, then mark it resolved.</div></div>
      {sel.length > 0 && <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
        {TO_STATES.map((s) => <button key={s} className={`btn sm ${s === "resolved" ? "primary" : ""}`} disabled={busy} onClick={() => void set(sel, s)}>{toLabel(s)}</button>)}
        <span className="spacer" />{busy && <span className="ea-pulse" />}<button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>}
      <div className="ea-grid-2-1">
        <div className="col minw0" style={{ gap: 12 }}>
          <DataTable rows={rows} columns={cols} rowKey={(t) => t.id} onRowClick={(t) => setOpen(t.id)} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "sev", dir: "desc" }} pageSize={25} dense
            toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="Name, CNAME or service" />
              <FilterChip label="State" options={TO_STATES.map((s) => ({ value: s, label: cap(s), count: ea.takeovers.filter((t) => t.state === s).length }))} selected={st} onChange={setSt} />
              <FilterChip label="Evidence" options={(["confirmed", "likely", "dns-only"] as const).map((s) => ({ value: s, label: s === "dns-only" ? "DNS only" : cap(s), count: ea.takeovers.filter((t) => t.fingerprint === s).length }))} selected={fp} onChange={setFp} />
              <span className="spacer" /><CopyMenu what="takeover candidates" rows={() => rows.map((t) => ({ host: t.host, cname: t.cname, service: t.service, severity: t.severity, evidence: t.fingerprint, confidence: t.confidence, state: t.state, first_seen: t.firstSeen, last_seen: t.lastSeen }))} /></div>}
            empty={<div className="ea-empty-sm">{coll?.error ? emptyNote(coll, "") : coll?.loading ? "Loading…" : ea.takeovers.length ? "Nothing in this state." : <><Icon name="checkCircle" size={16} /> No dangling CNAMEs found.</>}</div>} />
        </div>
        <Card title={cur ? cur.host : "Evidence"} sub={cur ? `${cur.service} · first seen ${dateShort(cur.firstSeen)}` : "Select a row to see what the check found"} pad>
          {cur ? <div className="col" style={{ gap: 10 }}>
            <div className="small">CNAME <span className="mono">{cur.cname}</span></div>
            <pre className="ea-pre" style={{ maxHeight: 260 }}>{cur.evidence || "No evidence text recorded."}</pre>
            <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
              {TO_STATES.filter((s) => s !== cur.state).map((s) => <button key={s} className={`btn sm ${s === "resolved" ? "primary" : ""}`} disabled={busy} onClick={() => void set([cur.id], s)}>{toLabel(s)}</button>)}
            </div>
            <button className="btn sm ghost" onClick={() => nav(`/easm/assets?type=subdomain&q=${encodeURIComponent(cur.host)}`)}><Icon name="search" size={13} />Find in inventory</button>
          </div> : <div className="ea-empty-sm">Nothing selected.</div>}
        </Card>
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- leaked credentials */
function Leaked() {
  const ea = useEa();
  const remote = ea.mode === "remote";
  const toast = useToast();
  const [st, setSt] = useState<string[]>(remote ? [] : ["new"]);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [imp, setImp] = useState(false);
  const rows = ea.leaked.filter((l) => (remote || !st.length || st.includes(l.status ?? "new")) && (!q || `${l.account} ${l.source}`.toLowerCase().includes(q.toLowerCase())));
  const ids = new Set(ea.identities.filter((i) => i.privileged).map((i) => i.value.toLowerCase()));
  const priv = (l: LeakedCred) => l.privileged || ids.has(l.account.toLowerCase());
  const set = (s: NonNullable<LeakedCred["status"]>) => { const r = setLeakedStatus(sel, s); toast(r.message, r.ok ? "check" : "alert"); setSel([]); };
  const cols: Column<LeakedCred>[] = [
    { key: "a", header: "Account", sort: (l) => l.account, render: (l) => <Cell mono sub={l.domain}>{l.account}</Cell>, width: 300 },
    { key: "p", header: "Privileged", sort: (l) => Number(priv(l)), render: (l) => (priv(l) ? <span className="ea-pill bad">Admin / role account</span> : <span className="faint">—</span>) },
    { key: "e", header: "Exposure", sort: (l) => l.exposure ?? "unknown", render: (l) => <span className={`ea-pill ${l.exposure === "plaintext" || l.exposure === "cookie" ? "bad" : ""}`}>{cap(l.exposure ?? "unknown")}</span> },
    { key: "s", header: "Breach / source", sort: (l) => l.source, render: (l) => <Cell>{l.source}</Cell> },
    { key: "d", header: "Breach date", sort: (l) => l.breachDate, render: (l) => <span className="small">{l.breachDate ? dateShort(l.breachDate) : "—"}</span> },
    { key: "st", header: "Status", sort: (l) => l.status ?? "new", render: (l) => <span className={`ea-pill ${(l.status ?? "new") === "new" ? "demo" : l.status === "reset" ? "live" : ""}`}>{l.status === "reset" ? "Password reset" : cap(l.status ?? "new")}</span>, hidden: remote },
    { key: "f", header: "Imported", sort: (l) => l.firstSeen, render: (l) => <Ago at={l.firstSeen} /> },
  ];
  return (
    <>
      <div className="callout info"><Icon name="key" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Accounts on the operator's domains that appear in breach data. Only the address, breach name, date and exposure type are kept, never the password. Force a reset and confirm MFA for each.{remote ? " The EASM server keeps no reset status, so track resets in your ticketing system." : " Then mark it reset."}</div></div>
      {sel.length > 0 && !remote && <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
        <button className="btn sm primary" onClick={() => set("reset")}><Icon name="check" size={13} />Password reset done</button>
        <button className="btn sm" onClick={() => set("ignored")}>Ignore (account gone)</button>
        <button className="btn sm" onClick={() => set("new")}>Reopen</button>
        <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>}
      <DataTable rows={rows} columns={cols} rowKey={(l) => l.id} selectable={!remote} selected={sel} onSelectedChange={setSel} initialSort={{ key: "p", dir: "desc" }} pageSize={25} dense
        toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="Account or breach" />
          {!remote && <FilterChip label="Status" options={(["new", "reset", "ignored"] as const).map((s) => ({ value: s, label: s === "reset" ? "Password reset" : cap(s), count: ea.leaked.filter((l) => (l.status ?? "new") === s).length }))} selected={st} onChange={setSt} />}
          <span className="spacer" />
          <CopyMenu what="leaked accounts" rows={() => rows.map((l) => ({ account: l.account, privileged: priv(l), exposure: l.exposure ?? "unknown", source: l.source, breach_date: l.breachDate, status: l.status ?? "new" }))} />
          <button className="btn sm" onClick={() => setImp(true)}><Icon name="upload" size={13} />Import breach data</button></div>}
        empty={<div className="ea-empty-sm">{ea.colls.leaked?.error ? emptyNote(ea.colls.leaked, "") : ea.leaked.length ? "Nothing in this state." : "No breach data imported yet."}</div>} />
      {imp && <LeakImport onClose={() => setImp(false)} onDone={(n) => toast(`Imported ${n} account(s)`, "check")} />}
    </>
  );
}
