import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, DataTable, FilterChip, SearchInput, Card, useToast, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { lobName, type CloudResource, type LeakedCred, type EaSubdomain, type Attribution } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa, useEaMode } from "./store";
import { Cell, LobTag, EaMenu, CopyMenu, agoShort, dateShort, cap, fmtN, Brand, RiskMeter, openEntity } from "./common";
import { setCloudSanctioned, setLeakedStatus, setAttribution } from "./actions";
import { IdentitiesTab, ReconTab, LeakImport } from "./intel";

type Tab = "shadow" | "leaked" | "identities" | "recon";

export function ShadowPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["shadow", "leaked", "identities", "recon"] as Tab[]).find((t) => t === sp.get("tab")) ?? "shadow") as Tab;
  const ea = useEa();
  const shadowN = ea.cloud.filter((c) => !c.sanctioned).length + ea.subdomains.filter((s) => s.live && s.attribution === "unverified").length;
  return (
    <EaFrame wide>
      <PageHeader title="Shadow IT & leaks" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Shadow IT" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "shadow" ? {} : { tab: t })} tabs={[
        { value: "shadow", label: "Shadow IT", count: shadowN },
        { value: "leaked", label: "Leaked credentials", count: ea.leaked.filter((l) => (l.status ?? "new") === "new").length },
        { value: "identities", label: "Identities", count: ea.identities.length },
        { value: "recon", label: "Recon leads", count: ea.recon.length },
      ]} />
      {tab === "shadow" && <ShadowIt />}
      {tab === "leaked" && <Leaked />}
      {tab === "identities" && <IdentitiesTab />}
      {tab === "recon" && <ReconTab />}
    </EaFrame>
  );
}

/* ---------------------------------------------------------------- shadow IT */
function ShadowIt() {
  const ea = useEa();
  const mode = useEaMode();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [prov, setProv] = useState<string[]>([]);
  const [state, setState] = useState<string[]>(["unsanctioned"]);
  const cloud = ea.cloud.filter((c) => (!q || `${c.name} ${c.account} ${c.kind} ${c.issue ?? ""}`.toLowerCase().includes(q.toLowerCase()))
    && (!prov.length || prov.includes(c.provider)) && (!state.length || state.includes(c.sanctioned ? "sanctioned" : "unsanctioned")));
  const unverified = ea.subdomains.filter((s) => s.live && (s.attribution === "unverified" || s.attribution === "third-party"));
  const cols: Column<CloudResource>[] = [
    { key: "r", header: "Risk", sort: (c) => c.risk, render: (c) => <RiskMeter v={c.risk} />, width: 110 },
    { key: "n", header: "Resource", sort: (c) => c.name, render: (c) => <Cell mono sub={`${c.kind} · ${c.region}`}>{c.name}</Cell>, width: 280 },
    { key: "p", header: "Provider", sort: (c) => c.provider, render: (c) => <Brand name={c.provider}>{c.provider}</Brand> },
    { key: "a", header: "Account / tenant", sort: (c) => c.account, render: (c) => <span className="mono small">{c.account}</span> },
    { key: "i", header: "Issue", render: (c) => <span className="small ellipsis" title={c.issue} style={{ maxWidth: 300, display: "inline-block" }}>{c.issue ?? <span className="faint">—</span>}</span> },
    { key: "s", header: "Status", sort: (c) => Number(c.sanctioned), render: (c) => <span className={`ea-pill ${c.sanctioned ? "live" : "demo"}`}>{c.sanctioned ? "Sanctioned" : "Unsanctioned"}</span> },
    { key: "lob", header: "LOB", sort: (c) => lobName(c.lob), render: (c) => <LobTag id={c.lob} /> },
    { key: "f", header: "First seen", sort: (c) => c.firstSeen, render: (c) => <span className="small muted">{agoShort(c.firstSeen)}</span> },
    { key: "x", header: "", width: 44, render: (c) => <EaMenu items={[
      { label: c.sanctioned ? "Mark unsanctioned" : "Mark sanctioned (known to IT)", icon: c.sanctioned ? "x" : "check", onClick: () => { const r = setCloudSanctioned(c.id, !c.sanctioned); toast(r.message, r.ok ? "check" : "alert"); } },
      { label: "Open in inventory", icon: "layers", onClick: () => openEntity("cloud", c.id) },
    ]} /> },
  ];
  const sCols: Column<EaSubdomain>[] = [
    { key: "h", header: "Live sub-domain", sort: (s) => s.host, render: (s) => <Cell mono sub={s.cname ? `CNAME → ${s.cname}` : s.ips.join(", ")}>{s.host}</Cell>, width: 320 },
    { key: "src", header: "Found by", render: (s) => <span className="small muted">{s.source.join(", ")}</span> },
    { key: "a", header: "Attribution", sort: (s) => s.attribution, render: (s) => <span className={`ea-pill ${s.attribution === "unverified" ? "demo" : "info"}`}>{cap(s.attribution.replace("-", " "))}</span> },
    { key: "f", header: "First seen", sort: (s) => s.firstSeen, render: (s) => <span className="small muted">{agoShort(s.firstSeen)}</span> },
    { key: "x", header: "", width: 44, render: (s) => <EaMenu items={(["owned", "third-party", "out-of-scope"] as Attribution[]).map((a) => ({ label: `Mark ${a.replace("-", " ")}`, icon: "dot", onClick: async () => { const r = await setAttribution("subdomain", s.host, a); toast(r.message, r.ok ? "check" : "alert"); } }))} /> },
  ];
  return (
    <>
      <div className="ea-kpigrid">
        <Kp label="Unsanctioned cloud resources" v={ea.cloud.filter((c) => !c.sanctioned).length} tone={ea.cloud.some((c) => !c.sanctioned) ? "high" : ""} />
        <Kp label="Public storage / database endpoints" v={ea.cloud.filter((c) => c.public && (c.kind === "Storage bucket" || c.kind === "Database endpoint")).length} tone="crit" />
        <Kp label="Live sub-domains nobody claimed" v={ea.subdomains.filter((s) => s.live && s.attribution === "unverified").length} />
        <Kp label="Third-party hosted names" v={ea.subdomains.filter((s) => s.attribution === "third-party").length} />
      </div>
      <Card title="Cloud resources outside the CMDB" sub="Public endpoints attributed to the operator through certificates, DNS and account IDs" pad={false}>
        {mode === "remote" && !ea.cloud.length ? <div className="ea-empty-sm">The EASM server does not inventory cloud accounts. Cloud-hosted IPs still appear in Assets with their provider.</div> : (
          <DataTable rows={cloud} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => openEntity("cloud", c.id)} initialSort={{ key: "r", dir: "desc" }} pageSize={15}
            toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="Name, account, issue" />
              <FilterChip label="Provider" options={[...new Set(ea.cloud.map((c) => c.provider))].map((p) => ({ value: p, label: p, count: ea.cloud.filter((c) => c.provider === p).length }))} selected={prov} onChange={setProv} />
              <FilterChip label="Status" options={[{ value: "unsanctioned", label: "Unsanctioned" }, { value: "sanctioned", label: "Sanctioned" }]} selected={state} onChange={setState} />
              <span className="spacer" /><CopyMenu what="cloud resources" rows={() => cloud.map((c) => ({ name: c.name, provider: c.provider, kind: c.kind, account: c.account, region: c.region, public: c.public, sanctioned: c.sanctioned, risk: c.risk, issue: c.issue ?? "", lob: lobName(c.lob), first_seen: c.firstSeen }))} /></div>}
            empty={<div className="ea-empty-sm">No cloud resources match.</div>} />
        )}
      </Card>
      <Card title="Names that answer but nobody owns" sub="Decide who owns each one; owned names are scanned on the parent seed's schedule" pad={false}>
        <DataTable rows={unverified} columns={sCols} rowKey={(s) => s.id} onRowClick={(s) => openEntity("subdomain", s.id)} initialSort={{ key: "f", dir: "desc" }} pageSize={10} empty={<div className="ea-empty-sm"><Icon name="checkCircle" size={16} /> Every live sub-domain has an owner.</div>} />
      </Card>
    </>
  );
}
function Kp({ label, v, tone }: { label: string; v: number; tone?: string }) {
  return <div className={`ea-kp ${tone ?? ""}`}><span className="ea-kp-v">{fmtN(v)}</span><span className="ea-kp-m">{label}</span></div>;
}

/* ---------------------------------------------------------------- leaked credentials */
function Leaked() {
  const ea = useEa();
  const toast = useToast();
  const [st, setSt] = useState<string[]>(["new"]);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [imp, setImp] = useState(false);
  const rows = ea.leaked.filter((l) => (!st.length || st.includes(l.status ?? "new")) && (!q || `${l.account} ${l.source}`.toLowerCase().includes(q.toLowerCase())));
  const ids = new Set(ea.identities.filter((i) => i.privileged).map((i) => i.value.toLowerCase()));
  const priv = (l: LeakedCred) => l.privileged || ids.has(l.account.toLowerCase());
  const set = (s: NonNullable<LeakedCred["status"]>) => { const r = setLeakedStatus(sel, s); toast(r.message, r.ok ? "check" : "alert"); setSel([]); };
  const cols: Column<LeakedCred>[] = [
    { key: "a", header: "Account", sort: (l) => l.account, render: (l) => <Cell mono sub={l.domain}>{l.account}</Cell>, width: 300 },
    { key: "p", header: "Privileged", sort: (l) => Number(priv(l)), render: (l) => (priv(l) ? <span className="ea-pill bad">Admin / role account</span> : <span className="faint">—</span>) },
    { key: "e", header: "Exposure", sort: (l) => l.exposure ?? "unknown", render: (l) => <span className={`ea-pill ${l.exposure === "plaintext" || l.exposure === "cookie" ? "bad" : ""}`}>{cap(l.exposure ?? "unknown")}</span> },
    { key: "s", header: "Breach / source", sort: (l) => l.source, render: (l) => <Cell>{l.source}</Cell> },
    { key: "d", header: "Breach date", sort: (l) => l.breachDate, render: (l) => <span className="small">{dateShort(l.breachDate)}</span> },
    { key: "st", header: "Status", sort: (l) => l.status ?? "new", render: (l) => <span className={`ea-pill ${(l.status ?? "new") === "new" ? "demo" : l.status === "reset" ? "live" : ""}`}>{l.status === "reset" ? "Password reset" : cap(l.status ?? "new")}</span> },
    { key: "f", header: "Imported", sort: (l) => l.firstSeen, render: (l) => <span className="small muted">{agoShort(l.firstSeen)}</span> },
  ];
  return (
    <>
      <div className="callout info"><Icon name="key" size={18} style={{ marginTop: 2 }} /><div className="small" style={{ color: "var(--ink-2)" }}>Accounts on the operator's domains that appear in breach data. Only the address, breach name, date and exposure type are kept — never the password. Force a reset and confirm MFA for each, then mark it reset.</div></div>
      {sel.length > 0 && <div className="ea-bulk"><span className="strong">{sel.length} selected</span>
        <button className="btn sm primary" onClick={() => set("reset")}><Icon name="check" size={13} />Password reset done</button>
        <button className="btn sm" onClick={() => set("ignored")}>Ignore (account gone)</button>
        <button className="btn sm" onClick={() => set("new")}>Reopen</button>
        <span className="spacer" /><button className="btn sm ghost" onClick={() => setSel([])}>Clear</button></div>}
      <DataTable rows={rows} columns={cols} rowKey={(l) => l.id} selectable selected={sel} onSelectedChange={setSel} initialSort={{ key: "p", dir: "desc" }} pageSize={25}
        toolbar={<div className="ea-toolbar"><SearchInput value={q} onChange={setQ} placeholder="Account or breach" />
          <FilterChip label="Status" options={(["new", "reset", "ignored"] as const).map((s) => ({ value: s, label: s === "reset" ? "Password reset" : cap(s), count: ea.leaked.filter((l) => (l.status ?? "new") === s).length }))} selected={st} onChange={setSt} />
          <span className="spacer" />
          <CopyMenu what="leaked accounts" rows={() => rows.map((l) => ({ account: l.account, privileged: priv(l), exposure: l.exposure ?? "unknown", source: l.source, breach_date: l.breachDate, status: l.status ?? "new" }))} />
          <button className="btn sm" onClick={() => setImp(true)}><Icon name="upload" size={13} />Import breach data</button></div>}
        empty={<div className="ea-empty-sm">{ea.leaked.length ? "Nothing in this state." : "No breach data imported yet."}</div>} />
      {imp && <LeakImport onClose={() => setImp(false)} onDone={(n) => toast(`Imported ${n} account(s)`, "check")} />}
    </>
  );
}
