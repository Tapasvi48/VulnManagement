import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, SearchInput, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { useColl, certsSlice, daysLeft, type EaCert } from "../../data/easm";
import { EaFrame } from "./frame";
import { GradeBadge, Cell, ESelect, CopyMenu, ChipX, dateShort, openHost, fmtN } from "./common";

const BUCKETS = [
  { key: "expired", label: "Expired", test: (d: number) => d < 0, tone: "var(--crit)" },
  { key: "7", label: "≤ 7 days", test: (d: number) => d >= 0 && d <= 7, tone: "var(--crit)" },
  { key: "30", label: "8–30 days", test: (d: number) => d > 7 && d <= 30, tone: "var(--high)" },
  { key: "90", label: "31–90 days", test: (d: number) => d > 30 && d <= 90, tone: "var(--med)" },
  { key: "ok", label: "> 90 days", test: (d: number) => d > 90, tone: "var(--low)" },
];

export function CertificatesPage() {
  const [sp, setSp] = useSearchParams();
  const certs = certsSlice.use();
  const hosts = useColl("hosts").rows;
  const remote = useColl("hosts").remote;
  const [q, setQ] = useState("");
  const [issuer, setIssuer] = useState("");
  const exp = sp.get("exp") ?? "";
  const grade = sp.get("grade") ?? "";
  const [selfSigned, setSelfSigned] = useState(false);
  const [legacy, setLegacy] = useState(false);
  const hmap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const setParam = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); };
  const b = BUCKETS.find((x) => x.key === exp);
  const rows = certs.filter((c) => (!b || b.test(daysLeft(c.notAfter))) && (!grade || (grade === "bad" ? ["C", "D", "F"].includes(c.grade) : c.grade === grade)) && (!issuer || c.issuer === issuer) && (!selfSigned || c.selfSigned) && (!legacy || c.protocols.some((p) => /1\.0|1\.1|SSL/.test(p)))
    && (!q || `${c.cn} ${c.sans.join(" ")} ${c.ip} ${c.issuer}`.toLowerCase().includes(q.toLowerCase())));
  const issuers = [...new Set(certs.map((c) => c.issuer))].sort();
  const cols: Column<EaCert>[] = [
    { key: "cn", header: "Subject", sort: (c) => c.cn, width: 280, render: (c) => <Cell sub={c.sans.length > 1 ? `+${c.sans.length - 1} SAN: ${c.sans.slice(1, 3).join(", ")}` : undefined} title={[c.cn, ...c.sans].join("\n")}><b>{c.cn}</b>{c.selfSigned && <span className="ea-pill demo" style={{ height: 18, marginLeft: 6 }}>self-signed</span>}</Cell> },
    { key: "ep", header: "Endpoint", sort: (c) => c.ip, render: (c) => <Cell sub={hmap.get(c.hostId)?.hostname || undefined}><span className="mono small">{c.ip}:{c.port}</span></Cell> },
    { key: "grade", header: "Grade", sort: (c) => "A+ABCDF".indexOf(c.grade), render: (c) => <GradeBadge g={c.grade} /> },
    { key: "exp", header: "Expires", sort: (c) => c.notAfter, render: (c) => { const d = daysLeft(c.notAfter); const bk = BUCKETS.find((x) => x.test(d))!; return <Cell sub={d < 0 ? `expired ${-d} d ago` : `${d} days left`}><span style={{ color: bk.tone, fontWeight: 600 }}>{dateShort(c.notAfter)}</span></Cell>; } },
    { key: "issuer", header: "Issuer", sort: (c) => c.issuer, render: (c) => <Cell>{c.issuer}</Cell> },
    { key: "proto", header: "Protocols", render: (c) => <span className="row wrap" style={{ gap: 4 }}>{c.protocols.map((p) => <span key={p} className="tag" style={/1\.0|1\.1|SSL/.test(p) ? { color: "var(--crit)", background: "var(--crit-soft)" } : undefined}>{p}</span>)}</span> },
    { key: "key", header: "Key / signature", render: (c) => <Cell sub={c.sigAlg}>{c.keyAlg}</Cell> },
    { key: "weak", header: "Weak ciphers", sort: (c) => c.weakCiphers.length, render: (c) => (c.weakCiphers.length ? <span className="mono small" style={{ color: "var(--high)" }} title={c.weakCiphers.join("\n")}>{c.weakCiphers.length}</span> : <span className="faint">—</span>) },
  ];
  return (
    <EaFrame wide>
      <PageHeader title="Certificates" crumbs={[{ label: "External ASM", to: "/easm" }]} actions={<CopyMenu what="certificates" rows={() => rows.map((c) => ({ cn: c.cn, sans: c.sans.join(" "), ip: c.ip, port: c.port, issuer: c.issuer, not_before: c.notBefore, not_after: c.notAfter, days_left: daysLeft(c.notAfter), grade: c.grade, protocols: c.protocols.join(" "), key: c.keyAlg, signature: c.sigAlg, self_signed: c.selfSigned, weak_ciphers: c.weakCiphers.join(" "), serial: c.serial }))} />} />
      {remote && <div className="callout info"><Icon name="info" size={16} /><div className="small">Certificates come from the scan's TLS phase and are shown from the last synced inventory.</div></div>}
      <div className="ea-certbuckets">{BUCKETS.map((x) => { const n = certs.filter((c) => x.test(daysLeft(c.notAfter))).length; return (
        <button key={x.key} className={`ea-cb ${exp === x.key ? "on" : ""}`} onClick={() => setParam("exp", exp === x.key ? "" : x.key)}><b style={{ color: n ? x.tone : "var(--ink-4)" }}>{n}</b><span>{x.label}</span></button>); })}
        <button className={`ea-cb ${grade === "bad" ? "on" : ""}`} onClick={() => setParam("grade", grade === "bad" ? "" : "bad")}><b style={{ color: "var(--high)" }}>{certs.filter((c) => ["C", "D", "F"].includes(c.grade)).length}</b><span>Grade C or worse</span></button>
      </div>
      <div className="ea-filters">
        <SearchInput value={q} onChange={setQ} placeholder="Name, SAN, IP, issuer" />
        <ESelect value={issuer} onChange={setIssuer} placeholder="Any issuer" options={issuers} />
        <ESelect value={grade} onChange={(v) => setParam("grade", v)} placeholder="Any grade" options={[{ value: "bad", label: "C or worse" }, "A+", "A", "B", "C", "D", "F"]} />
        <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={selfSigned} onChange={(e) => setSelfSigned(e.target.checked)} />Self-signed</label>
        <label className="row small" style={{ gap: 6 }}><input type="checkbox" className="checkbox" checked={legacy} onChange={(e) => setLegacy(e.target.checked)} />TLS 1.0/1.1</label>
        {(q || issuer || exp || grade || selfSigned || legacy) && <ChipX label="Clear filters" onClear={() => { setQ(""); setIssuer(""); setSelfSigned(false); setLegacy(false); setSp({}); }} />}
        <span className="spacer" /><span className="small muted">{fmtN(rows.length)} of {fmtN(certs.length)}</span>
      </div>
      <DataTable rows={rows} columns={cols} rowKey={(c) => c.id} onRowClick={(c) => openHost(c.hostId)} initialSort={{ key: "exp", dir: "asc" }} />
    </EaFrame>
  );
}
