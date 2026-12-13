import { useMemo, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { PageHeader, Card, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { LOBS_SEED } from "../../data/core";
import { isOpen, daysLeft, findingPriority, lobColor, type EaFinding } from "../../data/easm";
import { SeriesChart, HBars } from "../insights/widgets";
import { EaFrame } from "./frame";
import { Ring, Spark, Sev, Kev, RiskMeter, PriorityPill, TelcoTag, openEntity, openFinding, agoShort, fmtN, sevCounts, SevStack, Brand, vendorOf, MiniPhases } from "./common";
import { useEa } from "./store";
import { reloadAll } from "../../live/easm";
import { overlaySlice, validationOf } from "./actions";

const KIND_LABEL: Record<string, string> = { new_port: "New port", closed_port: "Port closed", service_change: "Service changed", new_host: "New host", host_down: "Host down", new_vuln: "New exposure", fixed_vuln: "Fixed", cert_expiry: "Certificate", new_subdomain: "New sub-domain", new_cert: "New certificate" };

export function OverviewPage() {
  const ea = useEa();
  const nav = useNavigate();
  const ov = overlaySlice.use();
  const [range, setRange] = useState<"30" | "90">("30");
  const open = useMemo(() => ea.findings.filter(isOpen), [ea.findings]);
  const ext = useMemo(() => new Set(ea.hosts.filter((h) => h.surface === "external").map((h) => h.id)), [ea.hosts]);
  const ranked = useMemo(() => open.map((f) => ({ f, p: findingPriority({ ...f, validation: validationOf(ov, f).v }, ea.hostById.get(f.hostId)).score })).sort((a, b) => b.p - a.p), [open, ov, ea.hostById]);
  const kev = open.filter((f) => f.kev);
  const kevSvc = [...new Map(kev.map((f) => [`${f.ip}:${f.port}`, f])).values()];
  const telco = open.filter((f) => f.telco && ext.has(f.hostId));
  const tos = ea.takeovers.filter((t) => t.state === "open");
  const certs = ea.certs.filter((c) => ext.has(c.hostId));
  const exp = { expired: certs.filter((c) => daysLeft(c.notAfter) < 0).length, d7: certs.filter((c) => daysLeft(c.notAfter) >= 0 && daysLeft(c.notAfter) <= 7).length, d30: certs.filter((c) => daysLeft(c.notAfter) > 7 && daysLeft(c.notAfter) <= 30).length, d90: certs.filter((c) => daysLeft(c.notAfter) > 30 && daysLeft(c.notAfter) <= 90).length };
  const weekAgo = Date.now() - 7 * 86400000;
  const recent = ea.changes.filter((c) => new Date(c.at).getTime() >= weekAgo);
  const newAssets = recent.filter((c) => c.kind === "new_host" || c.kind === "new_subdomain" || c.kind === "new_port").length;
  const shadow = ea.cloud.filter((c) => !c.sanctioned).length + ea.hosts.filter((h) => h.attribution === "unverified").length + ea.candidates.filter((c) => c.status === "pending").length;
  const leakedNew = ea.leaked.filter((l) => l.status === "new" || !l.status).length;
  const totalAssets = ea.domains.length + ea.subdomains.length + ea.hosts.length + ea.web.length + ea.ports.length + ea.certs.length + ea.cloud.length;
  const days = ea.daily.slice(-Number(range));
  const trend = days.map((d) => ({ label: new Date(d.at).toLocaleDateString(undefined, { day: "numeric", month: "short" }), exposures: d.exposures, critical: d.critical, kev: d.kev }));
  const scoreSeries = ea.daily.map((d) => d.score);
  const delta = ea.daily.length > 30 ? ea.score.score - ea.daily[ea.daily.length - 31].score : 0;
  const riskyHosts = [...ea.hosts].filter((h) => h.surface === "external").sort((a, b) => b.risk - a.risk).slice(0, 8);
  const byLob = LOBS_SEED.map((l) => ({ name: l.name, value: open.filter((f) => ea.lobOf(ea.hostById.get(f.hostId)) === l.id).length, color: lobColor(l.id), link: `/easm/exposures?lob=${l.id}` })).filter((x) => x.value).sort((a, b) => b.value - a.value);
  const running = ea.scans.filter((s) => s.status === "running" || s.status === "queued");
  const seeds = ea.targets.filter((t) => t.enabled);
  const noData = !ea.hosts.length && !ea.loading;

  return (
    <EaFrame wide>
      <PageHeader title="Attack surface overview" crumbs={[{ label: "External ASM" }]} actions={<>
        <button className="btn" onClick={() => nav("/easm/reports")}><Icon name="file" size={14} />Reports</button>
        <button className="btn primary" onClick={() => nav("/easm/scans?new=1")}><Icon name="play" size={14} />Run a scan</button>
      </>} />
      {ea.mode === "remote" && ea.errors.length && !ea.hosts.length ? (
        <Card><div className="ea-empty-big"><Icon name="alert" size={28} /><h3>The EASM server did not answer</h3><p className="muted">{ea.errors[0].k}: {ea.errors[0].error}. Check the server address in Settings, then reload.</p><div className="row" style={{ gap: 8 }}><button className="btn primary" onClick={() => reloadAll()}><Icon name="refresh" size={14} />Reload</button><button className="btn" onClick={() => nav("/easm/settings?tab=server")}>Server settings</button></div></div></Card>
      ) : ea.loading && !ea.hosts.length ? <div className="card ea-loading"><span className="ea-pulse" /> Loading the attack surface from the EASM server…</div> : noData ? (
        <Card><div className="ea-empty-big"><Icon name="target" size={28} /><h3>No assets yet</h3><p className="muted">Add a seed — a domain, IP range, ASN or host — and run the first scan. Discovered assets, services and exposures appear here.</p><button className="btn primary" onClick={() => nav("/easm/discovery?new=1")}><Icon name="plus" size={14} />Add a seed</button></div></Card>
      ) : (
        <>
          <div className="ea-hero2">
            <Card className="ea-scorecard">
              <div className="row" style={{ gap: 18, alignItems: "center" }}>
                <Ring value={ea.score.score} size={150} sub={`Grade ${ea.score.grade}`} />
                <div className="col grow minw0" style={{ gap: 6 }}>
                  <div className="xs muted upper">Exposure score</div>
                  <div className="row" style={{ gap: 8, alignItems: "baseline" }}><span className="ea-big">{ea.score.score}</span><span className="muted">/100</span>{delta !== 0 && <span className="small strong" style={{ color: delta > 0 ? "var(--low)" : "var(--crit)" }}>{delta > 0 ? "▲" : "▼"} {Math.abs(delta)} in 30 days</span>}</div>
                  <div className="small muted">Higher is safer. Each open problem below subtracts points; fixing it gives them back.</div>
                  {scoreSeries.length > 1 && <Spark data={scoreSeries} height={38} />}
                </div>
              </div>
              <div className="ea-factors" style={{ marginTop: 10 }}>
                {ea.score.factors.slice(0, 6).map((x) => <button key={x.key} className="r" onClick={() => nav(x.to)}><span className="grow">{x.label} <span className="muted">({x.count})</span></span><span className="mono small" style={{ color: "var(--crit)" }}>−{x.points}</span></button>)}
                {!ea.score.factors.length && <div className="small muted">Nothing is pulling the score down.</div>}
              </div>
            </Card>
            <div className="ea-kpigrid">
              <Kp label="Assets" value={fmtN(totalAssets)} meta={`${newAssets} new or changed this week`} icon="layers" onClick={() => nav("/easm/assets")} />
              <Kp label="Open exposures" value={fmtN(open.length)} meta={<SevStack counts={sevCounts(open)} />} icon="bug" onClick={() => nav("/easm/exposures")} />
              <Kp label="KEV-exposed services" value={kevSvc.length} meta={`${kev.length} known-exploited findings`} icon="zap" tone={kevSvc.length ? "crit" : undefined} onClick={() => nav("/easm/exposures?kev=1")} />
              <Kp label="Telecom planes exposed" value={telco.length} meta="Signalling, user plane, management" icon="wifi" tone={telco.length ? "crit" : undefined} onClick={() => nav("/easm/exposures?tab=telecom")} />
              <Kp label="Takeover risks" value={tos.length} meta={`${tos.filter((t) => t.fingerprint === "confirmed").length} confirmed`} icon="link" tone={tos.length ? "high" : undefined} onClick={() => nav("/easm/exposures?tab=takeover")} />
              <Kp label="Certificates ≤ 30 days" value={exp.expired + exp.d7 + exp.d30} meta={`${exp.expired} already expired`} icon="lock" tone={exp.expired ? "high" : undefined} onClick={() => nav("/easm/assets?type=certificate&expiry=expired,30")} />
              <Kp label="Shadow IT" value={shadow} meta="Unsanctioned cloud, unverified hosts, unreviewed finds" icon="eye" onClick={() => nav("/easm/shadow")} />
              <Kp label="Leaked credentials" value={leakedNew} meta={`${ea.leaked.filter((l) => l.privileged && l.status !== "reset").length} privileged, not reset`} icon="key" tone={leakedNew ? "high" : undefined} onClick={() => nav("/easm/shadow?tab=leaked")} />
            </div>
          </div>

          <div className="ea-grid-2-1">
            <Card title="Exposure trend" sub="Open exposures, critical and known-exploited, per day" actions={<Seg size="sm" value={range} onChange={setRange} options={[{ value: "30", label: "30 days" }, { value: "90", label: "90 days" }]} />}>
              {trend.length > 1 ? <SeriesChart data={trend} xKey="label" height={230} series={[{ key: "exposures", label: "Open exposures", color: "var(--accent)", as: "area" }, { key: "critical", label: "Critical", color: "var(--crit)", as: "line" }, { key: "kev", label: "KEV", color: "var(--high)", as: "line", dashed: true }]} /> : <div className="ea-empty-sm">The trend fills in after the first few scans.</div>}
            </Card>
            <Card title="Exposures by line of business" sub="Open, all severities">
              {byLob.length ? <HBars items={byLob} onPick={(l) => nav(l)} /> : <div className="ea-empty-sm">No LOB is set on the seeds yet.</div>}
            </Card>
          </div>

          <div className="ea-grid-1-1">
            <Card title="Fix these first" sub="Highest priority: severity, exploitation, exposure, asset criticality, validation" actions={<button className="btn sm ghost" onClick={() => nav("/easm/exposures")}>All exposures</button>}>
              <div className="ea-list">
                {ranked.slice(0, 8).map(({ f, p }) => <PrioRow key={f.id} f={f} p={p} />)}
                {!ranked.length && <div className="ea-empty-sm">No open exposures.</div>}
              </div>
            </Card>
            <Card title="Top risky assets" sub="External hosts by risk (0–100)" actions={<button className="btn sm ghost" onClick={() => nav("/easm/assets?type=ip")}>Inventory</button>}>
              <div className="ea-list">
                {riskyHosts.map((h) => {
                  const fs = open.filter((f) => f.hostId === h.id);
                  return (
                    <button key={h.id} className="ea-li" onClick={() => openEntity("ip", h.id)}>
                      <span className="col minw0 grow" style={{ textAlign: "left", gap: 1 }}><span className="mono small strong">{h.ip}</span><span className="xs muted ellipsis">{h.hostname || h.org}</span></span>
                      <span style={{ width: 80 }}><SevStack counts={sevCounts(fs)} /></span>
                      {fs.some((f) => f.kev) && <Kev />}
                      <RiskMeter v={h.risk} />
                    </button>
                  );
                })}
              </div>
            </Card>
          </div>

          <div className="ea-grid-3">
            <Card title="KEV-exposed services" sub="CISA known-exploited, internet-facing">
              <div className="ea-list">
                {kevSvc.slice(0, 6).map((f) => (
                  <button key={f.id} className="ea-li" onClick={() => openFinding(f.id)}>
                    <span className="col minw0 grow" style={{ textAlign: "left", gap: 1 }}><span className="small strong ellipsis">{f.vulnId}</span><span className="xs muted mono">{f.ip}:{f.port}</span></span>
                    <Brand name={vendorOf(f.name, f.evidence.output)} size={13}>{""}</Brand>
                    <Sev s={f.severity} />
                  </button>
                ))}
                {!kevSvc.length && <div className="ea-empty-sm">None — no KEV-listed version is visible from the internet.</div>}
              </div>
            </Card>
            <Card title="Certificate expiry" sub="Public TLS certificates">
              <div className="ea-certbars">
                {[["Expired", exp.expired, "var(--crit)", "expired"], ["≤ 7 days", exp.d7, "var(--high)", "30"], ["8–30 days", exp.d30, "var(--med)", "30"], ["31–90 days", exp.d90, "var(--low)", "90"]].map(([l, n, c, q]) => (
                  <button key={l as string} className="ea-certbar" onClick={() => nav(`/easm/assets?type=certificate&expiry=${q}`)}><span className="n" style={{ color: c as string }}>{n as number}</span><span className="l">{l as string}</span></button>
                ))}
              </div>
              <div className="ea-list" style={{ marginTop: 8 }}>
                {certs.filter((c) => daysLeft(c.notAfter) <= 30).sort((a, b) => daysLeft(a.notAfter) - daysLeft(b.notAfter)).slice(0, 4).map((c) => (
                  <button key={c.id} className="ea-li" onClick={() => openEntity("certificate", c.id)}><span className="grow ellipsis small" style={{ textAlign: "left" }}>{c.cn}</span><span className="small mono" style={{ color: daysLeft(c.notAfter) < 0 ? "var(--crit)" : "var(--high)" }}>{daysLeft(c.notAfter) < 0 ? `expired ${-daysLeft(c.notAfter)}d` : `${daysLeft(c.notAfter)}d`}</span></button>
                ))}
              </div>
            </Card>
            <Card title="Takeover risks" sub="Dangling CNAMEs to third-party services">
              <div className="ea-list">
                {tos.slice(0, 6).map((t) => (
                  <button key={t.id} className="ea-li" onClick={() => nav("/easm/exposures?tab=takeover")}>
                    <span className="col minw0 grow" style={{ textAlign: "left", gap: 1 }}><span className="small strong ellipsis">{t.host}</span><span className="xs muted ellipsis">→ {t.cname}</span></span>
                    <span className={`ea-pill ${t.fingerprint === "confirmed" ? "bad" : "demo"}`}>{t.fingerprint}</span>
                  </button>
                ))}
                {!tos.length && <div className="ea-empty-sm">No open takeover candidates.</div>}
              </div>
            </Card>
          </div>

          <div className="ea-grid-1-1">
            <Card title="New and changed this week" sub={`${recent.length} changes since ${new Date(weekAgo).toLocaleDateString(undefined, { day: "numeric", month: "short" })}`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/changes")}>Timeline</button>}>
              <div className="ea-list">
                {recent.slice(0, 8).map((c) => (
                  <button key={c.id} className="ea-li" onClick={() => (c.hostId ? openEntity("ip", c.hostId) : nav("/easm/changes"))}>
                    <span className="ea-kind">{KIND_LABEL[c.kind] ?? c.kind}</span>
                    <span className="grow ellipsis small" style={{ textAlign: "left" }}>{c.detail}</span>
                    <span className="xs muted nowrap">{agoShort(c.at)}</span>
                  </button>
                ))}
                {!recent.length && <div className="ea-empty-sm">No changes in the last 7 days.</div>}
              </div>
            </Card>
            <Card title="Attack paths and telecom planes" actions={<button className="btn sm ghost" onClick={() => nav("/easm/redteam")}>Red team</button>}>
              <div className="ea-list">
                {ea.paths.filter((p) => p.status !== "mitigated").slice(0, 3).map((p) => (
                  <button key={p.id} className="ea-li" onClick={() => nav(`/easm/redteam?path=${p.id}`)}><PriorityPill v={p.score} /><span className="grow ellipsis small strong" style={{ textAlign: "left" }}>{p.name}</span><span className="xs muted">{p.steps.length} steps</span></button>
                ))}
                {telco.slice(0, 4).map((f) => { const port = ea.ports.find((x) => x.hostId === f.hostId && x.port === f.port); return (
                  <button key={f.id} className="ea-li" onClick={() => openFinding(f.id)}>{port ? <TelcoTag port={port.port} proto={port.proto} service={port.service} product={port.product} title={port.title} /> : <span className="ea-pill bad">Telecom</span>}<span className="grow ellipsis small" style={{ textAlign: "left" }}>{f.ip}:{f.port}</span><Sev s={f.severity} /></button>
                ); })}
                {!ea.paths.length && !telco.length && <div className="ea-empty-sm">No attack paths or exposed telecom planes.</div>}
              </div>
            </Card>
          </div>

          <Card title="Scanning" sub={`${seeds.length} active seeds · ${ea.nodes.filter((n) => n.status !== "offline").length} of ${ea.nodes.length} scanners online`} actions={<button className="btn sm ghost" onClick={() => nav("/easm/scans")}>Scans</button>}>
            {running.length ? (
              <div className="ea-list">{running.map((s) => (
                <button key={s.id} className="ea-li" onClick={() => nav(`/easm/scans?scan=${s.id}`)}>
                  {s.status === "running" ? <span className="ea-pulse" /> : <Icon name="clock" size={14} />}
                  <span className="small strong" style={{ width: 70 }}>#{s.num}</span>
                  <span className="grow ellipsis small" style={{ textAlign: "left" }}>{ea.targetById.get(s.targetId ?? "")?.label ?? s.scope} · {s.message}</span>
                  <MiniPhases phases={s.phases} />
                  <span className="mono small" style={{ width: 40, textAlign: "right" }}>{s.progress}%</span>
                </button>
              ))}</div>
            ) : <div className="small muted">No scan is running. Last completed {agoShort(ea.scans.filter((s) => s.status === "completed").map((s) => s.finishedAt ?? s.startedAt).sort().reverse()[0])}.</div>}
          </Card>
        </>
      )}
    </EaFrame>
  );
}

function Kp({ label, value, meta, icon, tone, onClick }: { label: string; value: ReactNode; meta?: ReactNode; icon: string; tone?: "crit" | "high"; onClick?: () => void }) {
  return (
    <button className={`card ea-kp ${tone ?? ""}`} onClick={onClick}>
      <div className="row" style={{ gap: 8 }}><span className="ea-kp-ic"><Icon name={icon} size={16} /></span><span className="small muted grow ellipsis" style={{ textAlign: "left" }}>{label}</span></div>
      <div className="ea-kp-v">{value}</div>
      {meta && <div className="xs muted ea-kp-m">{meta}</div>}
    </button>
  );
}
function PrioRow({ f, p }: { f: EaFinding; p: number }) {
  return (
    <button className="ea-li" onClick={() => openFinding(f.id)}>
      <PriorityPill v={p} />
      <span className="col minw0 grow" style={{ textAlign: "left", gap: 1 }}><span className="small strong ellipsis">{f.name}</span><span className="xs muted mono">{f.ip}{f.port ? `:${f.port}` : ""}</span></span>
      {f.kev && <Kev />}
      <Sev s={f.severity} />
    </button>
  );
}

