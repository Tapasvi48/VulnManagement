import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useToast, copyText, toCsv } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED } from "../../data/core";
import { baselineSlice, scoreBreakdown, priorityOf, isOpen, daysLeft, telcoClassify, lobName, CATEGORIES, SEVS, logEa, type EaFinding, type EaHost, type EaPort } from "../../data/easm";
import { isRemote, easmFetch } from "../../live/easm";
import { useColl } from "./store";
import { Ring, Sev, Kev, Cvss, Epss, BarList, ESelect, EaMenu, SevStack, openFinding, openHost, hostLob, sevCounts, fmtN, dateShort, cap, SEV_COLOR, Brand, vendorOf } from "./common";
import { deliveryFor } from "./actions";

export function AssessmentView({ initialLob = "", title = "External attack surface assessment" }: { initialLob?: string; title?: string }) {
  const toast = useToast();
  const nav = useNavigate();
  const targets = useColl("targets").rows;
  const hostsAll = useColl("hosts").rows;
  const portsAll = useColl("ports").rows;
  const findingsAll = useColl("findings").rows;
  const changes = useColl("changes").rows;
  const takeovers = useColl("takeovers").rows;
  const certsAll = useColl("certs").rows;
  const leaked = useColl("leaked").rows;
  const baseline = baselineSlice.use();
  const [lob, setLob] = useState(initialLob);
  const [surface, setSurface] = useState("external");
  const tmap = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets]);
  const hosts = hostsAll.filter((h) => (!surface || h.surface === surface) && (!lob || hostLob(h, tmap) === lob));
  const hids = new Set(hosts.map((h) => h.id));
  const hmap = new Map(hosts.map((h) => [h.id, h]));
  const ports = portsAll.filter((p) => hids.has(p.hostId));
  const findings = findingsAll.filter((f) => hids.has(f.hostId));
  const certs = certsAll.filter((c) => hids.has(c.hostId));
  const open = findings.filter(isOpen);
  const sc = scoreBreakdown(findings, certs, takeovers, ports, hosts, leaked);
  const counts = sevCounts(open);
  const kev = open.filter((f) => f.kev);
  const fixList = open.filter((f) => f.severity !== "info").map((f) => ({ f, h: hmap.get(f.hostId), p: priorityOf(f, hmap.get(f.hostId)) })).sort((a, b) => b.p - a.p).slice(0, 25);
  const byCat = CATEGORIES.map((c) => ({ c, l: open.filter((f) => f.category === c) })).filter((x) => x.l.length);
  const telco = ports.map((p) => ({ p, t: telcoClassify(p.port, p.proto, p.service, p.product, p.title), h: hmap.get(p.hostId) })).filter((x) => x.t);
  const risky = ports.filter((p) => p.risk >= 60 && !telcoClassify(p.port, p.proto, p.service, p.product, p.title)).sort((a, b) => b.risk - a.risk).slice(0, 15);
  const expiring = certs.filter((c) => daysLeft(c.notAfter) <= 30).sort((a, b) => a.notAfter.localeCompare(b.notAfter));
  const drift = changes.filter((c) => new Date(c.at) > new Date(baseline.at) && (!c.hostId || hids.has(c.hostId)));
  const openTo = takeovers.filter((t) => t.state === "open");
  const scopeLabel = `${surface ? cap(surface) : "All"} surface${lob ? ` · ${lobName(lob)}` : ""}`;
  const today = new Date().toISOString();

  const fixRows = () => fixList.map(({ f, h }, i) => ({ rank: i + 1, vuln_id: f.vulnId, name: f.name, severity: f.severity, kev: f.kev ? "yes" : "no", cvss: f.cvss, epss: f.epss, ip: f.ip, port: f.port ?? "", hostname: h?.hostname ?? "", lob: lobName(h ? hostLob(h, tmap) : undefined), category: f.category, remediation: f.remediation }));
  const svcRows = (list: EaPort[]) => list.map((p) => { const h = hmap.get(p.hostId); const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title); return { ip: p.ip, port: p.port, proto: p.proto, service: p.service, product: `${p.product} ${p.version}`.trim(), hostname: h?.hostname ?? "", telecom: t?.short ?? "", risk: p.risk, guidance: t?.guidance ?? "" }; });
  const asText = () => [
    `EXTERNAL ATTACK SURFACE ASSESSMENT — ${scopeLabel}`, `Generated ${dateShort(today)} · TelecomSec External ASM`, "",
    `Surface health: ${sc.score}/100 (grade ${sc.grade})`, `Live hosts: ${hosts.filter((h) => h.up).length} · exposed services: ${ports.length} · open findings: ${open.length} (${counts.critical} critical, ${counts.high} high) · KEV: ${kev.length}`,
    `Telecom planes reachable: ${telco.length} · certificates expired or ≤30 days: ${expiring.length} · open takeover candidates: ${openTo.length} · drift since baseline: ${drift.length}`, "",
    "FIX FIRST (KEV first, then EPSS × CVSS, telecom plane, exposure)",
    ...fixList.map(({ f, h }, i) => `${String(i + 1).padStart(2)}. [${f.severity.toUpperCase()}${f.kev ? " · KEV" : ""}] ${f.name} (${f.vulnId}) — ${f.ip}${f.port ? ":" + f.port : ""} ${h?.hostname ?? ""}\n    Fix: ${f.remediation}`), "",
    "BY CATEGORY", ...byCat.map(({ c, l }) => `- ${c}: ${l.length} open (${SEVS.map((s) => `${l.filter((f) => f.severity === s).length} ${s}`).filter((x) => !x.startsWith("0")).join(", ")})`), "",
    "TELECOM INTERFACES EXPOSED", ...(telco.length ? telco.map(({ p, t, h }) => `- ${p.ip}:${p.port}/${p.proto} ${t!.short} on ${h?.hostname ?? "?"} — ${t!.guidance}`) : ["- none"]), "",
    "OTHER RISKY SERVICES", ...(risky.length ? risky.map((p) => `- ${p.ip}:${p.port}/${p.proto} ${p.service} ${p.product} ${p.version} (risk ${p.risk}/100)`) : ["- none"]), "",
    "CERTIFICATES EXPIRED OR EXPIRING ≤30 DAYS", ...(expiring.length ? expiring.map((c) => `- ${c.cn} on ${c.ip}:${c.port} — ${daysLeft(c.notAfter) < 0 ? `expired ${-daysLeft(c.notAfter)} days ago` : `${daysLeft(c.notAfter)} days left`} (grade ${c.grade})`) : ["- none"]),
  ].join("\n");
  const copy = async (what: "text" | "fix" | "services" | "telecom") => {
    const ok = await copyText(what === "text" ? asText() : what === "fix" ? toCsv(fixRows()) : toCsv(svcRows(what === "telecom" ? telco.map((x) => x.p) : [...telco.map((x) => x.p), ...risky])));
    toast(ok ? `Copied ${what === "text" ? "report as text" : what === "fix" ? "fix list as CSV" : "services as CSV"}` : "The browser blocked clipboard access", ok ? "copy" : "alert");
  };
  const send = async () => {
    if (isRemote()) { const r = await easmFetch("/report/send", { method: "POST" }); return toast(r.ok ? "Report sent through the alert channels" : r.error ?? "Failed", r.ok ? "send" : "alert"); }
    const ch = deliveryFor("info");
    logEa("Sent assessment report", `${scopeLabel} → ${ch.join(", ") || "no channel"}`);
    toast(ch.length ? `Report summary sent to ${ch.join(", ")} (demo)` : "No enabled alert channel — add one under Alerts → Channels", ch.length ? "send" : "alert");
  };
  return (
    <>
      <div className="ea-filters">
        <ESelect value={surface} onChange={setSurface} placeholder="All surfaces" options={[{ value: "external", label: "External surface" }, { value: "internal", label: "Internal surface" }]} />
        <ESelect value={lob} onChange={setLob} placeholder="All lines of business" options={LOBS_SEED.map((l) => ({ value: l.id, label: l.name }))} />
        <span className="spacer" />
        <EaMenu button="btn" icon="copy" label="Copy" width={230} items={[
          { label: "Copy report as text", icon: "file", onClick: () => void copy("text") },
          { label: "Copy fix list as CSV", icon: "table", onClick: () => void copy("fix") },
          { label: "Copy exposed services as CSV", icon: "table", onClick: () => void copy("services") },
          { label: "Copy telecom exposures as CSV", icon: "wifi", onClick: () => void copy("telecom") },
        ]} />
        <button className="btn sm" onClick={() => window.print()}><Icon name="file" size={13} />Print / PDF</button>
        <button className="btn sm primary" onClick={() => void send()}><Icon name="send" size={13} />Send to channels</button>
      </div>
      <div className="ea-report">
        <div className="card"><div className="card-body row wrap" style={{ gap: 24, alignItems: "center" }}>
          <Ring value={sc.score} size={140} sub={`grade ${sc.grade}`} />
          <div className="col grow minw0" style={{ gap: 6 }}>
            <h2>{title}</h2>
            <div className="small muted">{scopeLabel} · generated {dateShort(today)} · baseline accepted {dateShort(baseline.at)}</div>
            <p className="small">The surface scores <b>{sc.score}/100</b>. {kev.length ? <><b>{kev.length}</b> finding{kev.length === 1 ? " is" : "s are"} on CISA's Known Exploited Vulnerabilities list and should be fixed first. </> : "No KEV-listed vulnerability is open. "}
              {telco.length ? <><b>{telco.length}</b> telecom signalling or management interface{telco.length === 1 ? " is" : "s are"} reachable, which should never be the case on the public internet. </> : ""}
              {expiring.length ? <>{expiring.length} certificate{expiring.length === 1 ? " has" : "s have"} expired or expire within 30 days. </> : ""}{openTo.length ? <>{openTo.length} sub-domain{openTo.length === 1 ? " is" : "s are"} open to takeover.</> : ""}</p>
            <div style={{ maxWidth: 420 }}><SevStack counts={counts} /></div>
            <div className="row wrap small" style={{ gap: 14 }}>{SEVS.map((s) => <span key={s} className="row" style={{ gap: 5 }}><span className="status-dot" style={{ background: SEV_COLOR[s] }} />{counts[s]} {s}</span>)}</div>
          </div>
        </div></div>

        <div className="grid g4">
          {[{ n: hosts.filter((h) => h.up).length, l: "Live hosts" }, { n: ports.length, l: "Exposed services" }, { n: open.length, l: "Open findings" }, { n: kev.length, l: "KEV exposures", c: "var(--crit)" }].map((k) => (
            <section key={k.l} className="card ea-kpi" style={{ cursor: "default" }}><span className="v" style={k.c ? { color: k.c } : undefined}>{fmtN(k.n)}</span><span className="l">{k.l}</span></section>
          ))}
        </div>

        <div className="card"><div className="card-head"><h3>1. Fix first</h3><span className="small muted">KEV first, then EPSS × CVSS, telecom plane and internet exposure</span></div>
          <div className="card-body" style={{ padding: 0 }}><div className="ea-tbl-scroll"><table className="tbl">
            <thead><tr><th style={{ width: 36 }}>#</th><th>Finding</th><th>Asset</th><th>Sev</th><th>CVSS</th><th>EPSS</th><th>Fix</th></tr></thead>
            <tbody>{fixList.map(({ f, h }, i) => (
              <tr key={f.id} className="clickable" onClick={() => openFinding(f.id)}>
                <td className="mono">{i + 1}</td>
                <td><span className="ea-cell2"><span className="ea-cell" title={f.name}>{f.name}</span><span className="s"><span className="mono">{f.vulnId}</span> {f.kev && <Kev />}</span></span></td>
                <td><span className="ea-cell2"><span className="mono small">{f.ip}{f.port ? `:${f.port}` : ""}</span><span className="s ellipsis" title={h?.hostname}>{h?.hostname}</span></span></td>
                <td><Sev s={f.severity} /></td><td><Cvss v={f.cvss} /></td><td><Epss v={f.epss} /></td>
                <td><span className="ea-cell small" title={f.remediation} style={{ maxWidth: 280 }}>{f.remediation}</span></td>
              </tr>
            ))}</tbody>
          </table>{!fixList.length && <div className="ea-empty-sm">Nothing open in this scope.</div>}</div></div>
        </div>

        <div className="ea-grid-1-1">
          <div className="card"><div className="card-head"><h3>2. Findings by category</h3></div><div className="card-body">
            <BarList rows={byCat.map(({ c, l }) => ({ label: c, value: l.length, segs: SEVS.map((s) => ({ value: l.filter((f) => f.severity === s).length, color: SEV_COLOR[s] })), onClick: () => nav("/easm/exposures") }))} />
          </div></div>
          <div className="card"><div className="card-head"><h3>3. Drift since baseline</h3><span className="small muted">{drift.length} change(s)</span></div><div className="card-body">
            <BarList rows={[...drift.reduce((m, c) => m.set(c.kind, (m.get(c.kind) ?? 0) + 1), new Map<string, number>())].map(([k, n]) => ({ label: k.replace(/_/g, " "), value: n, color: "var(--info)", onClick: () => nav("/easm/changes") }))} />
          </div></div>
        </div>

        <div className="card"><div className="card-head"><h3>4. Telecom interfaces exposed</h3><span className="small muted">{telco.length}</span></div><div className="card-body col" style={{ gap: 10 }}>
          {!telco.length && <div className="ea-empty-sm">No signalling, mobile-core or OAM interface found in this scope.</div>}
          {telco.map(({ p, t, h }) => (
            <div key={p.id} className="ea-li" onClick={() => h && openHost(h.id)}>
              <Sev s={t!.severity} />
              <div className="main"><div className="t1">{t!.short} · {p.ip}:{p.port}/{p.proto} <span className="muted">{h?.hostname}</span></div><div className="t2" title={t!.guidance}>{t!.guidance}</div></div>
              <span className="tag">{t!.plane}</span>
            </div>
          ))}
        </div></div>

        <div className="card"><div className="card-head"><h3>5. Other exposed services</h3><span className="small muted">risk ≥ 60/100</span></div><div className="card-body" style={{ padding: 0 }}><div className="ea-tbl-scroll"><table className="tbl">
          <thead><tr><th>Service</th><th>Product</th><th>Host</th><th>LOB</th><th>Risk</th></tr></thead>
          <tbody>{risky.map((p) => { const h: EaHost | undefined = hmap.get(p.hostId); return (
            <tr key={p.id} className="clickable" onClick={() => h && openHost(h.id)}><td className="mono">{p.ip}:{p.port}/{p.proto} <span className="muted">{p.service}</span></td>
              <td><Brand name={vendorOf(p.product, p.title)}>{`${p.product} ${p.version}`.trim()}</Brand></td><td><span className="ea-cell" title={h?.hostname}>{h?.hostname}</span></td><td className="small">{lobName(h ? hostLob(h, tmap) : undefined)}</td><td className="mono">{p.risk}</td></tr>
          ); })}</tbody></table>{!risky.length && <div className="ea-empty-sm">No other high-risk services.</div>}</div></div></div>

        <div className="card"><div className="card-head"><h3>6. Certificates</h3><span className="small muted">expired or ≤ 30 days</span></div><div className="card-body col" style={{ gap: 8 }}>
          {!expiring.length && <div className="ea-empty-sm">No certificate expires within 30 days.</div>}
          {expiring.map((c) => { const d = daysLeft(c.notAfter); return (
            <div key={c.id} className="row small" style={{ gap: 10 }}><span className={`ea-pill ${d < 0 ? "bad" : "demo"}`}>{d < 0 ? `expired ${-d}d` : `${d}d left`}</span><span className="mono ellipsis grow" title={c.cn}>{c.cn}</span><span className="muted mono">{c.ip}:{c.port}</span></div>
          ); })}
        </div></div>
        <div className="small faint">Scores and priorities are computed from the rows held for this scope. Findings marked risk-accepted or false positive are excluded: {findings.filter((f: EaFinding) => f.status === "accepted" || f.status === "false-positive").length} in this scope.</div>
      </div>
    </>
  );
}
