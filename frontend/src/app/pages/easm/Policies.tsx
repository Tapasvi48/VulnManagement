import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, Toggle, Drawer, useToast, Seg } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { personName } from "../../data/core";
import {
  useColl, certsSlice, policiesSlice, refListsSlice, POLICY_STEPS, POLICY_DEFAULTS, isRemote, easmFetch, logEa, isOpen, daysLeft, telcoClassify,
  type Policy, type PolicyValue, type EaSev,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { agoShort, Sev, openHost, openFinding, CopyMenu } from "./common";

type Tab = "controls" | "ondemand" | "weekly";

export function PoliciesPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") as Tab) || "controls";
  return (
    <EaFrame>
      <PageHeader title="Policies & controls" crumbs={[{ label: "External ASM", to: "/easm" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "controls" ? {} : { tab: t })} tabs={[{ value: "controls", label: "Exposure controls" }, { value: "ondemand", label: "On-demand scan policy" }, { value: "weekly", label: "Weekly scan policy" }]} />
      {tab === "controls" ? <Controls /> : <PolicyEditor which={tab} />}
    </EaFrame>
  );
}

/* ------------------------------------------------------------------ continuous controls */
interface Item { key: string; label: string; sub?: string; hostId?: string; findingId?: string }
interface Control { id: string; name: string; framework: string; severity: EaSev; why: string; items: Item[]; checked: number }

function useControls(): Control[] {
  const hosts = useColl("hosts").rows;
  const ports = useColl("ports").rows;
  const web = useColl("web").rows;
  const findings = useColl("findings").rows;
  const takeovers = useColl("takeovers").rows;
  const certs = certsSlice.use();
  const lists = refListsSlice.use();
  return useMemo(() => {
    const ext = new Set(hosts.filter((h) => h.surface === "external").map((h) => h.id));
    const hmap = new Map(hosts.map((h) => [h.id, h]));
    const extPorts = ports.filter((p) => ext.has(p.hostId));
    const label = (id: string) => { const h = hmap.get(id); return h ? `${h.ip}${h.hostname ? " · " + h.hostname : ""}` : id; };
    const admin = new Set((lists.find((l) => l.name === "Remote admin ports")?.values ?? ["22", "23", "3389", "5900"]).map(Number));
    const peers = new Set(lists.find((l) => l.name === "Roaming partner signalling peers")?.values ?? []);
    const extFind = findings.filter((f) => ext.has(f.hostId) && isOpen(f));
    const https = web.filter((w) => w.scheme === "https" && ext.has(w.hostId));
    const extCerts = certs.filter((c) => ext.has(c.hostId));
    const sig = extPorts.filter((p) => { const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title); return t && /signal|user plane|control/i.test(t.plane); });
    const mgmt = extPorts.filter((p) => { const t = telcoClassify(p.port, p.proto, p.service, p.product, p.title); return t && /manage|oam|bmc/i.test(t.plane + t.short); });
    return [
      { id: "c-sig", name: "No telecom signalling reachable from the internet", framework: "GSMA FS.11 / FS.20 style", severity: "critical", why: "SS7/SIGTRAN, Diameter, GTP, PFCP and SIP belong behind a signalling firewall or the IPX; an internet-facing listener lets anyone attempt location tracking, interception or fraud.", checked: extPorts.length, items: sig.filter((p) => !peers.has(p.ip)).map((p) => ({ key: p.id, label: `${p.ip}:${p.port}/${p.proto}`, sub: `${p.service} ${p.product}`.trim(), hostId: p.hostId })) },
      { id: "c-mgmt", name: "No management planes on the internet", framework: "CIS 12.2 / NIST AC-17", severity: "critical", why: "BMCs (iLO, iDRAC), EMS/OSS consoles, NETCONF, SNMP and TR-069 give full control of network elements and are frequent initial-access targets.", checked: extPorts.length, items: mgmt.map((p) => ({ key: p.id, label: `${p.ip}:${p.port}/${p.proto}`, sub: `${p.service} ${p.product}`.trim(), hostId: p.hostId })) },
      { id: "c-kev", name: "No open KEV-listed vulnerability on external hosts", framework: "CISA BOD 22-01", severity: "critical", why: "Known-exploited vulnerabilities on the perimeter are what attackers use first; KEV entries carry federal fix deadlines for a reason.", checked: extFind.length, items: extFind.filter((f) => f.kev).map((f) => ({ key: f.id, label: `${f.vulnId} on ${f.ip}${f.port ? ":" + f.port : ""}`, sub: f.name, findingId: f.id })) },
      { id: "c-admin", name: "Remote administration only through the bastion", framework: "CIS 4.6", severity: "high", why: "SSH, Telnet, RDP and VNC open to the internet invite credential stuffing and brute force.", checked: extPorts.length, items: extPorts.filter((p) => admin.has(p.port)).map((p) => ({ key: p.id, label: `${p.ip}:${p.port}`, sub: `${p.service} ${p.product} ${p.version}`.trim(), hostId: p.hostId })) },
      { id: "c-take", name: "No dangling DNS (takeover candidates)", framework: "OWASP ASVS 14.x", severity: "high", why: "A CNAME pointing at an unclaimed cloud resource lets anyone serve content, phish or steal cookies on our domain.", checked: takeovers.length, items: takeovers.filter((t) => t.state === "open").map((t) => ({ key: t.id, label: t.host, sub: `→ ${t.cname} (${t.service}, ${t.fingerprint})` })) },
      { id: "c-cert", name: "No expired or soon-expiring certificates (30 days)", framework: "Operational hygiene", severity: "high", why: "Expired certificates break customer journeys and train users to click through warnings.", checked: extCerts.length, items: extCerts.filter((c) => daysLeft(c.notAfter) <= 30).map((c) => ({ key: c.id, label: c.cn, sub: `${c.ip}:${c.port} · ${daysLeft(c.notAfter) < 0 ? `expired ${-daysLeft(c.notAfter)} d ago` : `${daysLeft(c.notAfter)} d left`}`, hostId: c.hostId })) },
      { id: "c-tls", name: "TLS 1.2+ only, no weak ciphers", framework: "NIST SP 800-52r2", severity: "medium", why: "TLS 1.0/1.1 and export/RC4/3DES ciphers are deprecated and fail PCI DSS.", checked: extCerts.length, items: extCerts.filter((c) => c.protocols.some((p) => /1\.0|1\.1|SSL/.test(p)) || c.weakCiphers.length).map((c) => ({ key: c.id, label: `${c.ip}:${c.port}`, sub: [...c.protocols.filter((p) => /1\.0|1\.1|SSL/.test(p)), ...c.weakCiphers.slice(0, 2)].join(", "), hostId: c.hostId })) },
      { id: "c-hsts", name: "HSTS on every HTTPS service", framework: "OWASP Secure Headers", severity: "medium", why: "Without Strict-Transport-Security a first visit can be downgraded to HTTP and intercepted.", checked: https.length, items: https.filter((w) => w.missingHeaders.includes("Strict-Transport-Security")).map((w) => ({ key: w.id, label: w.url, sub: w.title, hostId: w.hostId })) },
      { id: "c-owner", name: "Every external host has an owner", framework: "Asset management", severity: "low", why: "Unowned hosts are where findings go to age; ownership routes tickets and alerts.", checked: hosts.filter((h) => h.surface === "external").length, items: hosts.filter((h) => h.surface === "external" && h.up && !h.owner).slice(0, 500).map((h) => ({ key: h.id, label: label(h.id), sub: h.asnHolder, hostId: h.id })) },
    ];
  }, [hosts, ports, web, findings, takeovers, certs, lists]);
}

function Controls() {
  const ctrls = useControls();
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<"all" | "failing" | "passing">("all");
  const c = ctrls.find((x) => x.id === open);
  const failing = ctrls.filter((x) => x.items.length).length;
  const shown = ctrls.filter((x) => filter === "all" || (filter === "failing" ? x.items.length : !x.items.length));
  return (
    <>
      <div className="ea-ctl-head">
        <div><div className="ea-ctl-n" style={{ color: failing ? "var(--crit)" : "var(--low)" }}>{ctrls.length - failing}/{ctrls.length}</div><div className="small muted">controls passing</div></div>
        <div className="small" style={{ color: "var(--ink-2)", maxWidth: 640 }}>Each control is re-evaluated against the latest scan data every time this page opens. A control fails while any item breaks it — fix the item, or record an exception by triaging the finding or adding the source to a reference list (e.g. approved signalling peers).</div>
        <span className="spacer" />
        <Seg size="sm" value={filter} onChange={setFilter} options={[{ value: "all", label: "All" }, { value: "failing", label: "Failing" }, { value: "passing", label: "Passing" }]} />
      </div>
      <div className="col" style={{ gap: 8 }}>
        {shown.map((x) => (
          <button key={x.id} className={`ea-ctl ${x.items.length ? "fail" : "pass"}`} onClick={() => setOpen(x.id)}>
            <span className="ea-ctl-ic"><Icon name={x.items.length ? "x" : "check"} size={15} /></span>
            <div className="grow minw0" style={{ textAlign: "left" }}><b>{x.name}</b><div className="small muted ellipsis">{x.framework} · {x.checked} checked</div></div>
            <Sev s={x.severity} />
            <span className={`ea-pill ${x.items.length ? "bad" : "live"}`} style={{ minWidth: 92, justifyContent: "center" }}>{x.items.length ? `${x.items.length} failing` : "Passing"}</span>
            <Icon name="chevronRight" size={16} />
          </button>
        ))}
      </div>
      <Drawer open={!!c} onClose={() => setOpen(null)} title={c?.name ?? ""} sub={c ? `${c.framework} · ${c.items.length ? `${c.items.length} failing of ${c.checked}` : `all ${c.checked} passing`}` : undefined}
        actions={c && c.items.length ? <CopyMenu what="failing items" rows={() => c.items.map((i) => ({ control: c.name, item: i.label, detail: i.sub ?? "" }))} /> : undefined}>
        {c && <>
          <div className="callout info"><Icon name="info" size={16} /><div className="small">{c.why}</div></div>
          {c.items.length ? (
            <div className="ea-list">{c.items.slice(0, 300).map((i) => (
              <button key={i.key} className="ea-li" onClick={() => (i.findingId ? openFinding(i.findingId) : i.hostId ? openHost(i.hostId) : undefined)}>
                <Icon name="x" size={13} style={{ color: "var(--crit)" }} /><span className="mono small ellipsis" style={{ maxWidth: 260 }}>{i.label}</span><span className="small muted ellipsis grow">{i.sub}</span>{(i.hostId || i.findingId) && <Icon name="chevronRight" size={14} />}
              </button>
            ))}</div>
          ) : <div className="ea-empty-sm"><Icon name="checkCircle" size={18} /> Nothing breaks this control right now.</div>}
        </>}
      </Drawer>
    </>
  );
}

/* ------------------------------------------------------------------ scan policies */
function PolicyEditor({ which }: { which: "ondemand" | "weekly" }) {
  const toast = useToast();
  const all = policiesSlice.use();
  const [draft, setDraft] = useState<Policy>(() => ({ ...all[which] }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(all[which]);
  const set = (k: string, v: PolicyValue) => setDraft((d) => ({ ...d, [k]: v }));
  const save = async () => {
    if (isRemote()) { const r = await easmFetch("/policies", { method: "PUT", body: { [which]: draft } }); if (!r.ok) return toast(r.error ?? "Save failed", "alert"); }
    policiesSlice.set((p) => ({ ...p, [which]: draft, updatedAt: new Date().toISOString(), updatedBy: "tapasvi@telecomsec.io" }));
    logEa("policy.save", which); toast("Scan policy saved — the next run uses it", "check");
  };
  return (
    <>
      <div className="row wrap">
        <span className="small muted">{which === "ondemand" ? "Used by Scan now, seed-added and scheduled per-seed runs." : "Used by the weekly re-scan of every enabled seed (Settings → Pipeline → Weekly scan policy)."} Last changed {agoShort(all.updatedAt)} by {personName(all.updatedBy)}.</span>
        <span className="spacer" />
        <button className="btn" onClick={() => setDraft({ ...POLICY_DEFAULTS, ...(which === "weekly" ? { ports: "auto" } : {}) })}><Icon name="reset" size={14} />Defaults</button>
        <button className="btn" disabled={!dirty} onClick={() => setDraft({ ...all[which] })}>Discard</button>
        <button className="btn primary" disabled={!dirty} onClick={() => void save()}><Icon name="check" size={14} />Save policy</button>
      </div>
      <div className="ea-steps">
        {POLICY_STEPS.map((s, i) => {
          const v = draft[s.key];
          const on = s.type === "tools" ? Array.isArray(v) && v.length > 0 : s.type === "bool" ? !!v : s.type === "deep" ? v !== "off" : true;
          return (
            <div key={s.key} className={`ea-flow-step ${on ? "" : "off"}`}>
              <span className="ea-phase-n">{i + 1}</span>
              <div className="grow minw0">
                <div className="row"><b>{s.label}</b><span className="spacer" />{s.type === "bool" && <Toggle on={!!v} onChange={(x) => set(s.key, x)} label={s.label} />}</div>
                <div className="small muted">{s.what}</div>
                {s.type === "tools" && <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>{s.tools!.map((t) => { const sel = Array.isArray(v) && v.includes(t); return <button key={t} className={`ea-chipt ${sel ? "on" : ""}`} onClick={() => set(s.key, sel ? (v as string[]).filter((x) => x !== t) : [...(Array.isArray(v) ? v : []), t])}>{sel && <Icon name="check" size={12} />}{t}</button>; })}</div>}
                {s.type === "ports" && <div style={{ marginTop: 6 }}><Seg size="sm" value={String(v ?? "top")} onChange={(x) => set(s.key, x)} options={[{ value: "top", label: "Top 1000" }, { value: "auto", label: "Automatic" }, { value: "full", label: "All 65,535" }]} /></div>}
                {s.type === "deep" && <div style={{ marginTop: 6 }}><Seg size="sm" value={String(v ?? "due")} onChange={(x) => set(s.key, x)} options={[{ value: "off", label: "Off" }, { value: "due", label: "When due" }, { value: "always", label: "Every run" }]} /></div>}
              </div>
            </div>
          );
        })}
      </div>
    </>
  );
}
