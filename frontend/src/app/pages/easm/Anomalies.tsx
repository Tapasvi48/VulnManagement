import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Card, PageLoading, SearchInput, DataTable, Toggle, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { SEV_RANK, type EaChange, type EaSev } from "../../data/easm";
import { EaFrame } from "./frame";
import { useEa } from "./store";
import { Sev, ESelect, ChipX, CopyMenu, fmtN, cap } from "./common";
import { useEaGet, EaStat, EaStatStrip, Panel, Updated, ErrNote, DemoNote, Ago, openIp, demoAnomaly, SEV_LIST, SEV_VAR, type AiAnomaly } from "./dashkit";

const KIND_LABEL: Record<string, string> = { new_port: "New port", closed_port: "Port closed", service_change: "Service changed", new_host: "New host", host_down: "Host down", new_vuln: "New exposure", fixed_vuln: "Fixed", cert_expiry: "Certificate", new_subdomain: "New sub-domain", new_cert: "New certificate" };
const kindLabel = (k: string) => KIND_LABEL[k] ?? cap(k.replace(/_/g, " "));

interface Row { ip: string; count: number; z: number; kinds: string[]; hostname: string; worst?: EaSev; last?: string }

export function AnomaliesPage() {
  const ea = useEa();
  const nav = useNavigate();
  const remote = ea.mode === "remote";
  const srv = useEaGet<AiAnomaly>("/ai/anomaly");
  const demo = useMemo(() => (remote ? undefined : demoAnomaly(ea)), [remote, ea]);
  const an: AiAnomaly | undefined = remote ? srv.data : demo;
  const win = an?.window_days ?? 14;
  const inWin = useMemo(() => {
    const cut = Date.now() - win * 864e5;
    return ea.changes.filter((c) => new Date(c.at).getTime() >= cut).sort((a, b) => b.at.localeCompare(a.at));
  }, [ea.changes, win]);
  const byIp = useMemo(() => {
    const m = new Map<string, EaChange[]>();
    inWin.forEach((c) => { const l = m.get(c.ip) ?? []; l.push(c); m.set(c.ip, l); });
    return m;
  }, [inWin]);
  const rows: Row[] = useMemo(() => (an?.anomalies ?? []).map((a) => {
    const cs = byIp.get(a.ip) ?? [];
    const worst = cs.reduce<EaSev | undefined>((m, c) => (!m || SEV_RANK[c.severity] > SEV_RANK[m] ? c.severity : m), undefined);
    return { ip: a.ip, count: a.count, z: a.z, kinds: a.sample_kinds ?? [], hostname: ea.hosts.find((h) => h.ip === a.ip)?.hostname ?? "", worst, last: cs[0]?.at };
  }), [an, byIp, ea.hosts]);
  const anomalous = useMemo(() => new Set(rows.map((r) => r.ip)), [rows]);
  const burst = useMemo(() => new Set((an?.burst_days ?? []).map((b) => b.day)), [an]);

  // per-day counts for the window, drawn from the change stream (the server reports only the burst days)
  const days = useMemo(() => {
    const out: { day: string; n: number }[] = [];
    for (let i = win - 1; i >= 0; i--) out.push({ day: new Date(Date.now() - i * 864e5).toISOString().slice(0, 10), n: 0 });
    const idx = new Map(out.map((d, i) => [d.day, i]));
    inWin.forEach((c) => { const i = idx.get(c.at.slice(0, 10)); if (i !== undefined) out[i].n++; });
    return out;
  }, [inWin, win]);
  const dayMax = Math.max(1, ...days.map((d) => d.n));
  const mix = an?.severity_mix ?? {};
  const mixMax = Math.max(1, ...Object.values(mix));

  // deviation list filters
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [sev, setSev] = useState<EaSev | "">("");
  const [onlyAnom, setOnlyAnom] = useState(false);
  const [day, setDay] = useState("");
  const kinds = useMemo(() => [...new Set(inWin.map((c) => c.kind))].sort(), [inWin]);
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return inWin.filter((c) => (!s || `${c.ip} ${c.detail} ${c.kind}`.toLowerCase().includes(s)) && (!kind || c.kind === kind) && (!sev || c.severity === sev) && (!onlyAnom || anomalous.has(c.ip)) && (!day || c.at.startsWith(day)));
  }, [inWin, q, kind, sev, onlyAnom, anomalous, day]);
  const active = !!(q || kind || sev || onlyAnom || day);
  const clear = () => { setQ(""); setKind(""); setSev(""); setOnlyAnom(false); setDay(""); };

  const anomCols: Column<Row>[] = [
    { key: "ip", header: "Host", sort: (r) => r.ip, render: (r) => <span className="ea-cell2"><span className="mono small strong">{r.ip}</span><span className="s ellipsis">{r.hostname || "—"}</span></span> },
    { key: "count", header: "Changes", width: 90, align: "right", sort: (r) => r.count, render: (r) => <b>{fmtN(r.count)}</b> },
    { key: "z", header: "Above normal", width: 160, sort: (r) => r.z, render: (r) => <span className="ea-rbar" title={`z-score ${r.z}`}><span className="m" style={{ width: 70 }}><span style={{ width: `${Math.min(100, (r.z / 4) * 100)}%`, background: r.z >= 3 ? "var(--crit)" : "var(--high)" }} /></span><span className="v mono">{r.z.toFixed(1)}σ</span></span> },
    { key: "kinds", header: "What changed", render: (r) => <span className="ea-chiprow">{r.kinds.map((k) => <span key={k} className="ea-chip">{kindLabel(k)}</span>)}</span> },
    { key: "worst", header: "Worst change", width: 110, sort: (r) => (r.worst ? SEV_RANK[r.worst] : 0), render: (r) => (r.worst ? <Sev s={r.worst} /> : <span className="faint">—</span>) },
    { key: "last", header: "Last change", width: 110, sort: (r) => r.last ?? "", render: (r) => <span className="small muted"><Ago at={r.last} /></span> },
    { key: "go", header: "", width: 110, render: (r) => <button className="btn sm ghost" onClick={(e) => { e.stopPropagation(); setOnlyAnom(false); setQ(r.ip); document.getElementById("ea-deviations")?.scrollIntoView({ behavior: "smooth" }); }}>Show changes</button> },
  ];
  const devCols: Column<EaChange>[] = [
    { key: "at", header: "When", width: 110, sort: (c) => c.at, render: (c) => <span className="small"><Ago at={c.at} /></span> },
    { key: "kind", header: "Change", width: 150, sort: (c) => c.kind, render: (c) => <span className="ea-chip">{kindLabel(c.kind)}</span> },
    { key: "ip", header: "Host", width: 170, sort: (c) => c.ip, render: (c) => <span className="mono small">{c.ip}{c.port ? <span className="muted">:{c.port}</span> : null}{anomalous.has(c.ip) && <Icon name="activity" size={12} style={{ color: "var(--crit)", marginLeft: 6, verticalAlign: -2 }} />}</span> },
    { key: "detail", header: "Detail", render: (c) => <span className="small ellipsis" title={c.detail}>{c.detail || "—"}</span> },
    { key: "sev", header: "Severity", width: 100, sort: (c) => SEV_RANK[c.severity], render: (c) => <Sev s={c.severity} /> },
  ];

  const loading = remote && srv.loading && !srv.data;
  return (
    <EaFrame wide>
      <PageHeader title="Anomalies" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Anomalies" }]} actions={<>
        {remote && <Updated at={srv.at} onReload={() => { srv.reload(); ea.colls.changes.reload(); }} loading={srv.loading} />}
        <button className="btn" onClick={() => nav("/easm/changes")}><Icon name="activity" size={14} />Change timeline</button>
      </>} />
      <div className="ea-dash">
        {!remote && <DemoNote />}
        <div className="small muted">Hosts whose rate of change over the last {win} days is a statistical outlier (more than {an?.z_threshold ?? 1.5} standard deviations above the average host), and days when the whole surface changed unusually fast. A host that suddenly opens services or swaps versions is worth a look even when no single change is severe.</div>
        {remote && srv.error && <ErrNote error={srv.error} onRetry={srv.reload} />}
        {loading ? <Card><PageLoading label="Scoring the change stream…" /></Card> : (
          <>
            <EaStatStrip>
              <EaStat icon="activity" label={`Changes in ${win} days`} value={fmtN(an?.total_changes ?? 0)} sub={`${fmtN(an?.unique_ips ?? 0)} hosts changed`} onClick={clear} />
              <EaStat icon="target" label="Anomalous hosts" value={fmtN(rows.length)} sub="Change rate above the bar" tone={rows.length ? "crit" : "ok"} onClick={() => { clear(); setOnlyAnom(true); }} active={onlyAnom} />
              <EaStat icon="zap" label="Burst days" value={fmtN(burst.size)} sub="Surface-wide spikes" tone={burst.size ? "high" : "ok"} />
              <EaStat icon="graph" label="Average per host" value={(an?.mean ?? 0).toFixed(1)} sub={`spread ${(an?.stdev ?? 0).toFixed(1)}`} />
              <EaStat icon="filter" label="Flag rule" value={`z ≥ ${an?.z_threshold ?? 1.5}`} sub={`more than ${(an?.threshold ?? 0).toFixed(1)} changes`} />
            </EaStatStrip>
            <div className="ea-g21">
              <Panel title="Changes per day" sub={burst.size ? "Red bars are burst days, more than 2 standard deviations above a normal day. Click a bar to list its changes." : "No day crossed the burst bar. Click a bar to list its changes."}>
                <div className="ea-colbars">
                  {days.map((d) => (
                    <div key={d.day} className={`c${burst.has(d.day) ? " burst" : ""}`} title={`${new Date(d.day).toLocaleDateString(undefined, { month: "short", day: "numeric" })}: ${d.n} change(s)`} onClick={() => setDay(day === d.day ? "" : d.day)} style={{ cursor: "pointer", outline: day === d.day ? "2px solid var(--accent)" : undefined }}>
                      <span style={{ height: `${(d.n / dayMax) * 100}%` }} />
                    </div>
                  ))}
                </div>
                <div className="ea-colbars-x"><span>{new Date(days[0].day).toLocaleDateString(undefined, { month: "short", day: "numeric" })}</span><span>Today</span></div>
              </Panel>
              <Panel title="Severity of changes" sub={`Over the last ${win} days`}>
                <div className="ea-sevrows">
                  {SEV_LIST.map((s) => (
                    <button key={s} className="ea-sevr" onClick={() => setSev(sev === s ? "" : s)}>
                      <span className="l"><span className="ea-dot" style={{ background: SEV_VAR[s] }} />{s}</span>
                      <span className="tr"><span style={{ width: `${((mix[s] ?? 0) / mixMax) * 100}%`, background: SEV_VAR[s] }} /></span>
                      <span className="n">{fmtN(mix[s] ?? 0)}</span>
                    </button>
                  ))}
                </div>
              </Panel>
            </div>
            <Panel title="Anomalous hosts" sub="Click a host to open it" pad={false}>
              <DataTable<Row> rows={rows} columns={anomCols} rowKey={(r) => r.ip} onRowClick={(r) => openIp(r.ip, ea)} pageSize={20} initialSort={{ key: "z", dir: "desc" }}
                empty={<div className="ea-empty-sm">{an?.total_changes ? "No host is changing faster than the rest of the surface." : "No changes recorded yet. Deviations appear after each rescan."}</div>} />
            </Panel>
            <div id="ea-deviations">
              <Panel title="Recent deviations" sub={`${fmtN(shown.length)} of ${fmtN(inWin.length)} changes in ${win} days`} pad={false}>
                <DataTable<EaChange> rows={shown} columns={devCols} rowKey={(c) => c.id} onRowClick={(c) => openIp(c.ip, ea)} pageSize={50} dense initialSort={{ key: "at", dir: "desc" }}
                  toolbar={<div className="ea-filters" style={{ width: "100%" }}>
                    <SearchInput value={q} onChange={setQ} placeholder="Search IP or detail" style={{ width: 220 }} />
                    <ESelect value={kind} onChange={setKind} placeholder="Any change" options={[{ value: "", label: "Any change" }, ...kinds.map((k) => ({ value: k, label: kindLabel(k) }))]} />
                    <ESelect<EaSev | ""> value={sev} onChange={setSev} placeholder="Any severity" options={[{ value: "", label: "Any severity" }, ...SEV_LIST.map((s) => ({ value: s, label: cap(s) }))]} />
                    <Toggle on={onlyAnom} onChange={setOnlyAnom} label="Anomalous hosts only" />
                    {day && <ChipX label={`Day: ${new Date(day).toLocaleDateString(undefined, { month: "short", day: "numeric" })}`} onClear={() => setDay("")} />}
                    {active && <button className="btn sm ghost" onClick={clear}>Clear</button>}
                    <span className="spacer" />
                    <CopyMenu what="changes" rows={() => shown.map((c) => ({ at: c.at, kind: c.kind, ip: c.ip, port: c.port ?? "", severity: c.severity, detail: c.detail, anomalous_host: anomalous.has(c.ip) ? "yes" : "no" }))} />
                  </div>}
                  empty={<div className="ea-empty-sm">{ea.colls.changes.error ? `Changes did not load (${ea.colls.changes.error}).` : ea.colls.changes.loading ? "Loading…" : active ? "No change matches the filters." : "No changes in this window."}</div>} />
              </Panel>
            </div>
          </>
        )}
      </div>
    </EaFrame>
  );
}
