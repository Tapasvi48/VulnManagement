/**
 * Where every EASM page reads its data.
 *
 * - demo:    no EASM server URL and the console is in demo mode → seeded slices (data/easm.ts), with a scan simulator.
 * - remote:  an EASM server URL is set → live/easm.ts loads and maps the real /api/easm routes.
 * - connect: the console is connected to a backend but no EASM server is configured → pages show "Connect your EASM
 *            server" (the user may explore sample data for this session).
 * Collections the EASM server has no route for (cloud inventory, attack paths, history) are derived from the live data or
 * shown empty in remote mode; configuration that only the console owns (rules, views, reports) stays in local slices.
 */
import { useEffect, useMemo, useSyncExternalStore } from "react";
import { backendSlice, backendBase } from "../../data/platform";
import { daysAgo } from "../../data/rng";
import {
  targetsSlice, scansSlice, failuresSlice, nodesSlice, hostsSlice, portsSlice, webSlice, certsSlice, findingsSlice, changesSlice, alertsSlice, domainsSlice, subdomainsSlice,
  takeoversSlice, candidatesSlice, identitiesSlice, leakedSlice, reconSlice, campaignsSlice, eaTicketsSlice, cloudSlice, pathsSlice, dailySlice, dnsSlice,
  scoreBreakdown, isOpen, technologies, netblocks, asns,
  type EaHost, type EaTarget, type EaFinding, type EaTakeover, type LeakedCred, type AttackPath, type CloudResource, type DailyPoint, type EaDns,
} from "../../data/easm";
import { easmConnSlice, easmSampleSlice, remoteSlice, loadRemote, type RemoteKey, type RemoteRow } from "../../live/easm";
import type { Slice } from "../../data/store";

export type EaMode = "demo" | "remote" | "connect";
export function useEaMode(): EaMode {
  const base = easmConnSlice.useSelect((c) => c.baseUrl.trim());
  const sample = easmSampleSlice.use();
  useSyncExternalStore(backendSlice.subscribe, () => backendSlice.get(), () => backendSlice.get());
  if (base) return "remote";
  return backendBase() && !sample ? "connect" : "demo";
}
export function eaModeNow(): EaMode {
  if (easmConnSlice.get().baseUrl.trim()) return "remote";
  return backendBase() && !easmSampleSlice.get() ? "connect" : "demo";
}

const DEMO: { [K in RemoteKey]: Slice<RemoteRow<K>[]> } = {
  targets: targetsSlice, hosts: hostsSlice, ports: portsSlice, certs: certsSlice, web: webSlice, findings: findingsSlice, changes: changesSlice, alerts: alertsSlice, scans: scansSlice,
  nodes: nodesSlice, takeovers: takeoversSlice, subdomains: subdomainsSlice, domains: domainsSlice, leaked: leakedSlice, identities: identitiesSlice, recon: reconSlice,
  candidates: candidatesSlice, failures: failuresSlice, campaigns: campaignsSlice, tickets: eaTicketsSlice,
};
const EMPTY: never[] = [];

export interface CollState<T> { rows: T[]; remote: boolean; loading: boolean; error?: string; at?: string; reload: () => void }
/** One collection: seed data in demo mode, the server's rows in remote mode, nothing while a server must be connected. */
export function useColl<K extends RemoteKey>(k: K): CollState<RemoteRow<K>> {
  const mode = useEaMode();
  const demo = (DEMO[k] as Slice<RemoteRow<K>[]>).use();
  const base = easmConnSlice.useSelect((c) => c.baseUrl.trim().replace(/\/+$/, ""));
  const st = remoteSlice.useSelect((s) => s[k]);
  useEffect(() => { if (mode === "remote" && (!st || st.base !== base) && !st?.loading) void loadRemote(k); }, [mode, base, k, st]);
  if (mode === "demo") return { rows: demo, remote: false, loading: false, reload: () => {} };
  if (mode === "connect") return { rows: EMPTY, remote: false, loading: false, reload: () => {} };
  return { rows: (st?.base === base ? (st?.rows ?? EMPTY) : EMPTY) as RemoteRow<K>[], remote: true, loading: !st || !!st.loading, error: st?.error, at: st?.at, reload: () => void loadRemote(k) };
}
/** Text for an empty table: says when the server failed or is still answering, so "nothing here" is never shown by mistake. */
export function emptyNote(c: { loading?: boolean; error?: string }, none: string): string {
  if (c.error) return `The EASM server did not answer (${c.error}). Use Reload at the top once it is back.`;
  if (c.loading) return "Loading from the EASM server…";
  return none;
}
/** Local-only data (no server route): demo seed in demo mode, empty otherwise. */
function useLocalData<T>(s: Slice<T[]>): T[] {
  const mode = useEaMode();
  const v = s.use();
  return mode === "demo" ? v : (EMPTY as T[]);
}

/* ---------------------------------------------------------------- attack paths derived from live data */
export function derivePaths(findings: EaFinding[], hosts: EaHost[], takeovers: EaTakeover[], leaked: LeakedCred[]): AttackPath[] {
  const hmap = new Map(hosts.map((h) => [h.id, h]));
  const out: AttackPath[] = [];
  const privLeak = leaked.find((l) => l.privileged && l.status !== "reset");
  const open = findings.filter((f) => isOpen(f) && hmap.get(f.hostId)?.surface !== "internal");
  for (const f of open.filter((x) => x.kev).slice(0, 4)) {
    const h = hmap.get(f.hostId);
    out.push({ id: `dp-kev-${f.id}`, name: `KEV on ${h?.hostname || f.ip} → foothold`, summary: `${f.name} is internet-facing and listed in CISA KEV.`, likelihood: "high", status: f.validation === "validated" ? "validated" : "open", lob: h?.lob ?? "", firstSeen: f.firstSeen, breakAt: 0,
      score: Math.min(100, 70 + Math.round(f.cvss * 2.5)), impact: "Remote code execution on an edge system", fix: f.remediation || "Apply the vendor fix for this CVE.",
      steps: [{ kind: "entry", label: f.name, tactic: "Initial Access", technique: "T1190 Exploit Public-Facing Application", evidence: f.evidence.output, findingId: f.id, hostId: f.hostId },
        ...(privLeak ? [{ kind: "pivot" as const, label: `Valid account from a breach (${privLeak.account})`, tactic: "Credential Access", technique: "T1078 Valid Accounts", evidence: `${privLeak.source}, first seen ${privLeak.firstSeen.slice(0, 10)}` }] : []),
        { kind: "impact", label: "Code execution on the exposed host", tactic: "Execution", technique: "T1203 Exploitation for Client Execution", evidence: "Impact follows from the CVE class; no exploitation was attempted." }] });
  }
  for (const f of open.filter((x) => x.telco).slice(0, 3)) {
    out.push({ id: `dp-tel-${f.id}`, name: `${f.name}`, summary: "A telecom interface answers from the internet.", likelihood: "medium", status: "open", lob: hmap.get(f.hostId)?.lob ?? "", firstSeen: f.firstSeen, breakAt: 0, score: f.severity === "critical" ? 86 : 70,
      impact: "Signalling abuse, fraud or element control", fix: f.remediation, steps: [{ kind: "entry", label: f.name, tactic: "Initial Access", technique: "T1190 Exploit Public-Facing Application", evidence: f.evidence.output, findingId: f.id, hostId: f.hostId },
        { kind: "impact", label: "Unscreened telecom messages processed", tactic: "Impact", technique: "T1565 Data Manipulation", evidence: "No partner allow-list evidence on this listener." }] });
  }
  for (const t of takeovers.filter((x) => x.state === "open" && x.fingerprint !== "dns-only").slice(0, 3)) {
    out.push({ id: `dp-to-${t.id}`, name: `Dangling CNAME ${t.host}`, summary: `${t.host} points to an unclaimed ${t.service} resource.`, likelihood: t.fingerprint === "confirmed" ? "high" : "medium", status: "open", lob: "", firstSeen: t.firstSeen, breakAt: 0,
      score: t.fingerprint === "confirmed" ? 80 : 62, impact: "Content served under the brand domain", fix: `Remove the CNAME or reclaim the ${t.service} resource.`,
      steps: [{ kind: "entry", label: `Claim ${t.cname}`, tactic: "Resource Development", technique: "T1584.001 Compromise Infrastructure: Domains", evidence: t.evidence },
        { kind: "impact", label: "Phishing or cookie theft on a trusted host", tactic: "Credential Access", technique: "T1539 Steal Web Session Cookie", evidence: "Depends on cookie scope of the parent domain." }] });
  }
  return out.sort((a, b) => b.score - a.score);
}

/* ---------------------------------------------------------------- the whole surface, with lookups */
export function useEa() {
  const mode = useEaMode();
  const targets = useColl("targets"), hosts = useColl("hosts"), ports = useColl("ports"), certs = useColl("certs"), web = useColl("web"), findings = useColl("findings");
  const changes = useColl("changes"), alerts = useColl("alerts"), scans = useColl("scans"), nodes = useColl("nodes"), takeovers = useColl("takeovers"), subdomains = useColl("subdomains");
  const domains = useColl("domains"), leaked = useColl("leaked"), identities = useColl("identities"), recon = useColl("recon"), candidates = useColl("candidates"), failures = useColl("failures");
  const campaigns = useColl("campaigns"), tickets = useColl("tickets");
  const cloud = useLocalData<CloudResource>(cloudSlice), demoPaths = useLocalData<AttackPath>(pathsSlice), dailyDemo = useLocalData<DailyPoint>(dailySlice), dns = useLocalData<EaDns>(dnsSlice);
  const colls = { targets, hosts, ports, certs, web, findings, changes, alerts, scans, nodes, takeovers, subdomains, domains, leaked, identities, recon, candidates, failures, campaigns, tickets };
  const loading = Object.values(colls).some((c) => c.loading);
  const errors = Object.entries(colls).filter(([, c]) => c.error).map(([k, c]) => ({ k, error: c.error! }));
  const derived = useMemo(() => {
    const hostById = new Map(hosts.rows.map((h) => [h.id, h]));
    const targetById = new Map(targets.rows.map((t) => [t.id, t]));
    const score = scoreBreakdown(findings.rows, certs.rows, takeovers.rows, ports.rows, hosts.rows, leaked.rows);
    const paths = mode === "remote" ? derivePaths(findings.rows, hosts.rows, takeovers.rows, leaked.rows) : demoPaths;
    const daily: DailyPoint[] = dailyDemo.length ? dailyDemo : hosts.rows.length ? [{ at: daysAgo(0), score: score.score, assets: hosts.rows.length + subdomains.rows.length + web.rows.length, exposures: findings.rows.filter(isOpen).length, critical: findings.rows.filter((f) => isOpen(f) && f.severity === "critical").length, kev: findings.rows.filter((f) => isOpen(f) && f.kev).length, newAssets: 0, fixed: 0 }] : [];
    return { hostById, targetById, score, paths, daily };
  }, [mode, hosts.rows, targets.rows, findings.rows, certs.rows, takeovers.rows, ports.rows, leaked.rows, demoPaths, dailyDemo, subdomains.rows, web.rows]);
  const techs = useMemo(() => technologies(ports.rows, web.rows, findings.rows), [ports.rows, web.rows, findings.rows]);
  const blocks = useMemo(() => netblocks(hosts.rows, ports.rows, targets.rows), [hosts.rows, ports.rows, targets.rows]);
  const asnRows = useMemo(() => asns(hosts.rows, targets.rows), [hosts.rows, targets.rows]);
  return {
    mode, loading, errors, colls,
    targets: targets.rows, hosts: hosts.rows, ports: ports.rows, certs: certs.rows, web: web.rows, findings: findings.rows, changes: changes.rows, alerts: alerts.rows, scans: scans.rows,
    nodes: nodes.rows, takeovers: takeovers.rows, subdomains: subdomains.rows, domains: domains.rows, leaked: leaked.rows, identities: identities.rows, recon: recon.rows, candidates: candidates.rows,
    failures: failures.rows, campaigns: campaigns.rows, tickets: tickets.rows, cloud, dns, techs, netblocks: blocks, asns: asnRows, ...derived,
    lobOf: (h?: EaHost) => (h ? h.lob ?? derived.targetById.get(h.targetId)?.lob : undefined),
    ownerOf: (h?: EaHost) => (h ? h.owner ?? derived.targetById.get(h.targetId)?.owner : undefined),
  };
}
export type Ea = ReturnType<typeof useEa>;
export type { EaTarget };
