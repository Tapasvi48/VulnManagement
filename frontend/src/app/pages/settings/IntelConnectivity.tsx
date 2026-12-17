/**
 * Threat intel feeds page, part 2: connectivity diagnostics, the CrowdStrike Falcon card and the
 * full list of prioritization inputs.
 *
 * Live: GET /api/system/connectivity (sources, proxy, certificate trust, skipped hosts), POST
 * /api/system/connectivity/test (one source or all: DNS, TCP / proxy CONNECT, TLS chain, HTTP) and
 * /reset; CrowdStrike: /api/crowdstrike/status, /test, /sync. Demo: sample results, simulated tests.
 * HTTPS stays on for every feed - the hosts redirect http to https or refuse it.
 */
import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../ui/icons";
import { BrandIcon } from "../../ui/brands";
import { Badge, Callout, PageLoading, Spinner, useToast } from "../../ui/kit";
import { isLive, liveDataSlice } from "../../live/sync";
import * as api from "../../live/api";
import type { ConnOverview, ConnResult, ConnSource, CsStatus } from "../../live/api";
import { Section } from "./common";

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const STEP_LABEL: Record<string, string> = {
  dns: "DNS", tcp: "TCP connect", proxy_dns: "Proxy DNS", proxy_tcp: "Proxy connect", proxy_connect: "Proxy CONNECT", tls: "TLS", http: "HTTP",
};
const GROUP_LABEL: Record<string, string> = { intel: "Threat intel", exploit: "Public exploit sources", advisory: "Vendor advisories", integration: "Integrations" };

/* ------------------------------------------------------------------ demo sample */
const DEMO_SOURCES: [string, string, ConnSource["group"], string, string, string | null][] = [
  ["cisa_kev", "CISA KEV catalog", "intel", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "Known exploited: rated Critical, never below High.", "intel"],
  ["epss", "FIRST EPSS API", "intel", "https://api.first.org/data/v1/epss", "Exploit probability for the public rating.", "intel"],
  ["nvd", "NVD CVE API", "intel", "https://services.nvd.nist.gov/rest/json/cves/2.0", "CVSS v3 and CWE when the scanner gives none.", "intel"],
  ["circl", "CIRCL CVE search", "intel", "https://cve.circl.lu/api/cve", "Reference links (advisories, PoC repositories).", "intel"],
  ["exploitdb", "ExploitDB", "exploit", "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", "Weaponized public exploit.", "intel"],
  ["metasploit", "Metasploit modules", "exploit", "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json", "Weaponized public exploit (Metasploit module).", "intel"],
  ["nuclei", "Nuclei templates", "exploit", "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json", "Working detection / PoC template.", "intel"],
  ["github_poc", "PoC-in-GitHub", "exploit", "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json", "Public proof-of-concept repositories.", "intel"],
  ["csaf:Cisco", "Cisco CSAF advisories", "advisory", "https://www.cisco.com/.well-known/csaf/provider-metadata.json", "Vendor advisories: affected products, fixed versions.", "advisory:csaf"],
  ["msrc", "Microsoft MSRC", "advisory", "https://api.msrc.microsoft.com/cvrf/v3.0", "Microsoft security updates (CVRF).", "advisory:msrc"],
  ["crowdstrike", "CrowdStrike Falcon API", "integration", "https://api.crowdstrike.com", "ExPRT rating, exploit status, actors.", "crowdstrike"],
];
function demoResult(url: string, i: number): ConnResult {
  const host = new URL(url.replace("{year}", "2021").replace("{cve}", "CVE-2021-44228")).hostname;
  const ms = (n: number) => n + (i * 7) % 23;
  return {
    url, host, port: 443, proxy: null, ok: true, reason: "Reachable (HTTP 200).", failed_step: null, tested_at: new Date().toISOString(), duration_ms: ms(310),
    certificate: { trusted: true, chain: [{ subject: `CN=${host}`, issuer: "CN=Zscaler Intermediate Root CA, O=Zscaler Inc.", subject_cn: host, issuer_cn: "Zscaler Intermediate Root CA" }, { subject: "CN=Zscaler Intermediate Root CA", issuer: "CN=Zscaler Root CA", subject_cn: "Zscaler Intermediate Root CA", issuer_cn: "Zscaler Root CA" }] },
    steps: [
      { step: "dns", ok: true, ms: ms(12), detail: `${host} -> 104.18.${10 + i}.${40 + i}` },
      { step: "tcp", ok: true, ms: ms(24), detail: `connected to 104.18.${10 + i}.${40 + i}:443` },
      { step: "tls", ok: true, ms: ms(61), detail: `TLSv1.3, certificate ${host} issued by Zscaler Intermediate Root CA` },
      { step: "http", ok: true, ms: ms(180), detail: "HTTP 200", status: 200 },
    ],
  };
}
export function demoConnectivity(): ConnOverview {
  return {
    offline: false, verify: true,
    proxy: { https_proxy: null, http_proxy: null, all_proxy: null, no_proxy: null, note: "Python reads the proxy from HTTPS_PROXY / NO_PROXY only - not from a PAC file. With Zscaler in tunnel mode no proxy is needed; only its root certificate must be trusted." },
    trust: { os_trust_store: true, extra_certificates: [], skipped_files: [], strict_x509: false },
    sources: DEMO_SOURCES.map(([id, name, group, url, role, sync], i) => ({
      id, name, group, url, test_url: url, role, sync, public: group !== "integration", host: new URL(url.replace("{year}", "2021").replace("{cve}", "x")).hostname,
      proxy: null, guard: null, last_test: demoResult(url, i),
    })),
  };
}

/* ------------------------------------------------------------------ connectivity */
function StatusBadge({ src, testing }: { src: ConnSource; testing: boolean }) {
  if (testing) return <span className="row" style={{ gap: 6 }}><span className="lv-spin" /> Testing…</span>;
  if (src.guard?.down) return <Badge tone="high">Skipped</Badge>;
  const t = src.last_test;
  if (!t) return <Badge>Not tested</Badge>;
  return t.ok ? <Badge tone="low">Reachable</Badge> : <Badge tone="crit">Failed{t.failed_step ? ` at ${STEP_LABEL[t.failed_step] ?? t.failed_step}` : ""}</Badge>;
}

function CopyUrl({ url }: { url: string }) {
  const toast = useToast();
  const copy = () => {
    const done = () => toast("URL copied", "check");
    if (typeof navigator !== "undefined" && navigator.clipboard) navigator.clipboard.writeText(url).then(done, () => toast("Copy failed: select the URL and copy it", "alert"));
  };
  return (
    <span className="row" style={{ gap: 4, minWidth: 0 }}>
      <code className="mono small" style={{ wordBreak: "break-all", userSelect: "all" }}>{url}</code>
      <button className="btn ghost sm icon" title="Copy URL" aria-label="Copy URL" onClick={copy}><Icon name="copy" size={13} /></button>
    </span>
  );
}

function StepList({ result }: { result: ConnResult }) {
  const chain = result.certificate?.chain ?? [];
  return (
    <div className="col" style={{ gap: 6, padding: "6px 0 4px" }}>
      <ol className="col" style={{ gap: 3, margin: 0, paddingLeft: 18 }}>
        {result.steps.map((s, i) => (
          <li key={i} className="small">
            <Icon name={s.ok ? "checkCircle" : "alert"} size={12} style={{ color: s.ok ? "var(--low)" : "var(--crit)" }} />{" "}
            <b>{STEP_LABEL[s.step] ?? s.step}</b> <span className="muted">{s.ms} ms</span> — {s.detail}
          </li>
        ))}
      </ol>
      {chain.length > 0 && (
        <div className="small">
          <b>Certificate chain {result.certificate?.trusted ? "(trusted)" : "(NOT trusted)"}:</b>
          <ul style={{ margin: "2px 0 0", paddingLeft: 18 }}>
            {chain.map((c, i) => <li key={i}><span className="mono">{c.subject || c.subject_cn}</span> <span className="muted">issued by</span> <span className="mono">{c.issuer || c.issuer_cn}</span></li>)}
          </ul>
        </div>
      )}
      <span className="muted small">Proxy: {result.proxy ?? "none (direct)"} · tested {new Date(result.tested_at).toLocaleString()}{result.duration_ms != null ? ` · ${result.duration_ms} ms` : ""}</span>
    </div>
  );
}

/** Runs a test of `request.id` when `request.n` changes (the feed table's "Test connection"). */
export function ConnectivitySection({ admin, request }: { admin: boolean; request?: { id: string; n: number } | null }) {
  const live = isLive();
  const toast = useToast();
  const [data, setData] = useState<ConnOverview | null>(() => (live ? null : demoConnectivity()));
  const [err, setErr] = useState<string | null>(null);
  const [savingTrust, setSavingTrust] = useState(false);
  const [addingCert, setAddingCert] = useState(false);
  const certInput = useRef<HTMLInputElement>(null);
  const [testing, setTesting] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [syncing, setSyncing] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    if (!live) return;
    try { setData(await api.connectivity.overview()); setErr(null); } catch (e) { setErr(msg(e)); }
  }, [live]);
  useEffect(() => { void load(); }, [load]);

  const addCert = async (file: File) => {
    setAddingCert(true);
    try {
      const r = await api.connectivity.addCertificate(file);
      toast(`Now trusting ${r.subject || r.file}. Testing every source again`, "check");
      await load();
      void test();
    } catch (e) { toast(msg(e), "alert"); } finally { setAddingCert(false); }
  };
  const changeTrust = async (verify: boolean) => {
    setSavingTrust(true);
    try {
      await api.publicSsl.set(verify);
      await load();
      toast("Feed settings saved. Run the connection check again.", "checkCircle");
    } catch (e) { toast(msg(e), "alert"); } finally { setSavingTrust(false); }
  };

  const apply = (results: ConnResult[]) => setData((d) => d && ({
    ...d, sources: d.sources.map((s) => { const r = results.find((x) => x.id === s.id); return r ? { ...s, last_test: r, guard: null } : s; }),
  }));

  const test = useCallback(async (id?: string) => {
    const ids = id ? [id] : (data?.sources ?? []).map((s) => s.id);
    setTesting(new Set(ids));
    try {
      if (!live) {
        await new Promise((r) => window.setTimeout(r, 900));
        apply((data?.sources ?? []).filter((s) => ids.includes(s.id)).map((s, i) => ({ ...demoResult(s.url, i), id: s.id, name: s.name })));
      } else {
        const r = await api.connectivity.test(id);
        apply(r.results);
        const failed = r.results.filter((x) => !x.ok);
        if (id && failed.length) setOpen((o) => new Set(o).add(id));
        toast(failed.length ? `${failed.length} of ${r.results.length} source${r.results.length === 1 ? "" : "s"} failed - see the reason on each row` : `${r.results.length} source${r.results.length === 1 ? "" : "s"} reachable`, failed.length ? "alert" : "checkCircle");
      }
    } catch (e) { toast(msg(e), "alert"); } finally { setTesting(new Set()); }
  }, [data, live, toast]);

  // "Test connection" from a feed's error line: scroll here and test that source.
  const lastReq = useRef(0);
  useEffect(() => {
    if (!request || request.n === lastReq.current || !data) return;
    lastReq.current = request.n;
    ref.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    setOpen((o) => new Set(o).add(request.id));
    void test(request.id);
  }, [request, data, test]);

  const reset = async () => {
    if (!live) { toast("Demo data: nothing is marked unreachable", "info"); return; }
    try { setData(await api.connectivity.reset()); toast("Cleared every unreachable mark; testing again", "refresh"); void test(); } catch (e) { toast(msg(e), "alert"); }
  };

  const sync = async (src: ConnSource) => {
    if (!src.sync) return;
    if (!live) { toast(`Demo data: ${src.name} sync simulated`, "checkCircle"); return; }
    setSyncing(src.id);
    try {
      if (src.sync === "intel") await api.intel.refresh();
      else if (src.sync === "crowdstrike") await api.crowdstrike.sync();
      else if (src.sync.startsWith("advisory:")) await api.advisorySyncOne(src.sync.slice(9));
      toast(src.sync === "intel" ? "Threat-intel refresh started (KEV, EPSS, NVD, exploit sources)" : `${src.name} sync started`, "refresh");
    } catch (e) { toast(msg(e), "alert"); } finally { setSyncing(null); }
  };

  const toggle = (id: string) => setOpen((o) => { const n = new Set(o); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const t = data?.trust;
  const p = data?.proxy;
  const proxyText = p?.https_proxy || p?.all_proxy || p?.http_proxy;
  const groups = Array.from(new Set((data?.sources ?? []).map((s) => s.group)));
  const anyTesting = testing.size > 0;

  return (
    <div ref={ref}>
      <Section title="Connectivity" icon="globe"
        sub="Each source with the exact URL the backend calls. A test checks DNS, the TCP or proxy connection, the TLS certificate chain and the HTTP answer. Feeds stay on HTTPS: these hosts redirect plain http to https or refuse it."
        right={admin ? (
          <span className="row" style={{ gap: 6 }}>
            <button className="btn sm" disabled={!data || anyTesting} onClick={() => void reset()} title="Forget every 'unreachable, retry at' mark and test again"><Icon name="reset" size={13} /> Reset and retry all</button>
            <button className="btn sm primary" disabled={!data || anyTesting} onClick={() => void test()}><Icon name="activity" size={13} /> {anyTesting && testing.size > 1 ? "Testing…" : "Test all"}</button>
          </span>
        ) : undefined}>
        {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the connectivity status: {err}</div>}
        {!data && !err && <PageLoading compact label="Loading the connectivity checks…" />}
        {data && (
          <div className="col" style={{ gap: 12 }}>
            {data.offline && <Callout tone="warn" title="Offline mode on">PUBLIC_INTEL_OFFLINE is set: public feeds are never contacted. Integrations are still tested.</Callout>}
            <div className="row wrap" style={{ gap: 18, alignItems: "flex-start" }}>
              <div className="col" style={{ gap: 3, minWidth: 220, flex: 1 }}>
                <span className="small strong"><Icon name="flow" size={13} /> Proxy</span>
                <span className="small">{proxyText ? <code className="mono">{proxyText}</code> : "None - direct connection (or Zscaler tunnel mode)"}{p?.no_proxy ? <> · bypassed for <code className="mono">{p.no_proxy}</code></> : null}</span>
                <span className="muted small">{p?.note}</span>
              </div>
              <div className="col" style={{ gap: 3, minWidth: 220, flex: 1 }}>
                <span className="small strong"><Icon name="lock" size={13} /> Certificate trust</span>
                <span className="small">OS certificate store: {t?.os_trust_store ? `used${t.os_certificates ? ` (${t.os_certificates} Windows roots read)` : ""}, so a Zscaler or VPN root that IT installed is trusted` : "not readable here (for example inside Docker): add the root below"}</span>
                <span className="small">Extra root certificates: {t?.extra_certificates.length ? t.extra_certificates.join(", ") : "none"}</span>
                {live && admin && <div className="row" style={{ gap: 8, alignItems: "center" }}>
                  <input ref={certInput} type="file" accept=".cer,.crt,.pem,.der" hidden onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void addCert(f); }} />
                  <button className="btn sm" disabled={addingCert || anyTesting} onClick={() => certInput.current?.click()}>{addingCert ? <Spinner size="sm" /> : <Icon name="plus" size={13} />} {addingCert ? "Adding…" : "Add root certificate"}</button>
                  <span className="muted small">On Windows: certmgr.msc, Trusted Root Certification Authorities, right-click the Zscaler or VPN root, All Tasks, Export as .cer. Works at once, no restart.</span>
                </div>}
                {!!t?.skipped_files.length && <span className="small" style={{ color: "var(--crit)" }}>Not certificates, skipped: {t.skipped_files.join(", ")}</span>}
                {live && admin && <label className="small">
                  <input type="checkbox" checked={!data.verify} disabled={savingTrust || anyTesting}
                    onChange={(e) => void changeTrust(!e.target.checked)} /> Retry anonymous public feeds when the certificate issuer is unknown
                </label>}
                <span className="muted small">Applies to CISA, FIRST, NVD, CIRCL, GitLab and raw GitHub downloads. Requests with API keys still require a trusted certificate.</span>
                {!data.verify && <span className="small" style={{ color: "var(--high)" }}>Retries after an unknown issuer error skip certificate checks. A proxy could alter those downloads.</span>}
              </div>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table className="lv-table">
                <thead><tr><th>Source</th><th>URL</th><th>Status</th><th style={{ width: 1 }} /></tr></thead>
                <tbody>
                  {groups.map((g) => (
                    <Fragment key={g}>
                      <tr><td colSpan={4} className="muted small strong" style={{ paddingTop: 12 }}>{GROUP_LABEL[g] ?? g}</td></tr>
                      {data.sources.filter((s) => s.group === g).map((s) => {
                        const r = s.last_test;
                        const isOpen = open.has(s.id);
                        return (
                          <Fragment key={s.id}>
                            <tr>
                              <td style={{ minWidth: 170 }}><div className="strong">{s.name}</div><div className="muted small">{s.role}</div></td>
                              <td style={{ maxWidth: 380 }}><CopyUrl url={s.test_url} /></td>
                              <td style={{ minWidth: 200 }}>
                                <StatusBadge src={s} testing={testing.has(s.id)} />
                                {s.guard?.note && <div className="small" style={{ color: "var(--high)", marginTop: 3 }}>{s.guard.note}</div>}
                                {r && !testing.has(s.id) && <div className="small" style={{ marginTop: 3, color: r.ok ? undefined : "var(--crit)" }}>{r.reason}</div>}
                              </td>
                              <td>
                                <span className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                                  {r && <button className="btn ghost sm" onClick={() => toggle(s.id)} aria-expanded={isOpen}>{isOpen ? "Hide steps" : "Steps"}</button>}
                                  {admin && <button className="btn sm" disabled={anyTesting} onClick={() => void test(s.id)}>Test</button>}
                                  {admin && s.sync && r?.ok && <button className="btn sm" disabled={syncing === s.id} onClick={() => void sync(s)} title="Pull this feed now"><Icon name="refresh" size={12} /> Sync now</button>}
                                </span>
                              </td>
                            </tr>
                            {isOpen && r && <tr><td /><td colSpan={3}><StepList result={r} /></td></tr>}
                          </Fragment>
                        );
                      })}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <span className="muted small">Behind a corporate proxy set HTTPS_PROXY / NO_PROXY for the backend (PAC files are not read); a Zscaler root goes in certs/ or the OS store via truststore. Steps: docs/network.md and certs/README.md. Last successful time per host is kept; three failures in a row skip a host for 15 minutes.</span>
          </div>
        )}
      </Section>
    </div>
  );
}

/* ------------------------------------------------------------------ CrowdStrike */
const DEMO_CS: CsStatus = {
  configured: true, sync: { status: "complete", finished_at: new Date(Date.now() - 2 * 3_600_000).toISOString(), cves_written: 412 }, total_cves: 1830,
  by_exprt: { CRITICAL: 96, HIGH: 311, MEDIUM: 802, LOW: 519, UNRATED: 102 }, actively_used: 58, cisa_kev: 141, with_actors: 77, telecom_actor_cves: 19,
  last_synced_at: new Date(Date.now() - 2 * 3_600_000).toISOString(), scan_cves: 1912, scan_cves_covered: 1611,
};
export function CrowdStrikeCard({ admin }: { admin: boolean }) {
  const live = isLive();
  const toast = useToast();
  const [st, setSt] = useState<CsStatus | null>(() => (live ? null : DEMO_CS));
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<"test" | "sync" | null>(null);
  const [testMsg, setTestMsg] = useState<{ ok: boolean; detail: string } | null>(null);
  const load = useCallback(async () => {
    if (!live) return;
    try { setSt(await api.crowdstrike.status()); setErr(null); } catch (e) { setErr(msg(e)); }
  }, [live]);
  useEffect(() => { void load(); }, [load]);
  const lobs = liveDataSlice.useSelect((d) => d.apiLobs) ?? [];
  const running = st?.sync?.status === "running" || st?.ingest?.status === "running";
  const saveLob = async (lob: string) => {
    try { await api.crowdstrike.saveIngest({ default_lob_id: lob, enabled: !!lob }); await load(); toast(lob ? "Spotlight findings will be imported at each sync" : "Spotlight findings import turned off", "checkCircle"); }
    catch (e) { toast(msg(e), "alert"); }
  };
  useEffect(() => {
    if (!live || !running) return;
    const t = window.setTimeout(() => void load(), 4000);
    return () => window.clearTimeout(t);
  }, [live, st, load, running]);

  const rated = st ? st.total_cves - (st.by_exprt.UNRATED ?? 0) : 0;
  const coverage = st && st.scan_cves ? Math.round((st.scan_cves_covered / st.scan_cves) * 100) : null;
  const testConn = async () => {
    if (!live) { setTestMsg({ ok: true, detail: "Demo data: connected to US-1, Spotlight and Intel scopes present." }); return; }
    setBusy("test");
    try { setTestMsg(await api.crowdstrike.test()); } catch (e) { setTestMsg({ ok: false, detail: msg(e) }); } finally { setBusy(null); }
  };
  const syncNow = async () => {
    if (!live) { toast("Demo data: CrowdStrike sync simulated", "checkCircle"); return; }
    setBusy("sync");
    try { setSt(await api.crowdstrike.sync()); toast("CrowdStrike sync started", "refresh"); } catch (e) { toast(msg(e), "alert"); } finally { setBusy(null); }
  };
  const syncState = st?.sync;
  return (
    <Section title={<span className="row" style={{ gap: 8 }}><BrandIcon name="crowdstrike" size={18} /> CrowdStrike Falcon Spotlight / ExPRT</span>}
      sub="The main threat source when connected: ExPRT rating, exploit status, actively exploited and actor / campaign context. CVEs it does not rate get a public rating from the inputs below."
      right={st?.configured && admin ? (
        <span className="row" style={{ gap: 6 }}>
          <button className="btn sm" disabled={!!busy} onClick={() => void testConn()}>{busy === "test" ? <Spinner size="sm" /> : <Icon name="activity" size={13} />} {busy === "test" ? "Testing…" : "Test connection"}</button>
          <button className="btn sm primary" disabled={!!busy || running} onClick={() => void syncNow()}>{running || busy === "sync" ? <Spinner size="sm" /> : <Icon name="refresh" size={13} />} {running ? "Syncing…" : "Sync now"}</button>
        </span>
      ) : undefined}>
      {err && <div className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not load the CrowdStrike status: {err}</div>}
      {!st && !err && <PageLoading compact label="Loading the CrowdStrike status…" />}
      {st && !st.configured && (
        <div className="row wrap" style={{ gap: 12, alignItems: "center" }}>
          <Badge>Not connected</Badge>
          <span className="small grow">Without CrowdStrike every CVE gets the public rating (KEV, exploit sources, EPSS, CVSS). Connect an API client with the Vulnerabilities: Read scope to use ExPRT.</span>
          <Link className="btn sm" to="/integrations/crowdstrike"><Icon name="plug" size={13} /> Connect CrowdStrike</Link>
        </div>
      )}
      {st?.configured && (
        <div className="col" style={{ gap: 10 }}>
          <div className="row wrap" style={{ gap: 10, alignItems: "center" }}>
            <Badge tone={syncState?.status === "failed" ? "crit" : "low"}>{syncState?.status === "failed" ? "Last sync failed" : syncState?.status === "running" ? "Syncing" : "Connected"}</Badge>
            <span className="small">Last sync: {st.last_synced_at ? new Date(st.last_synced_at).toLocaleString() : "never"}</span>
            <Link className="link small" to="/integrations/crowdstrike">Integration settings</Link>
          </div>
          <div className="row wrap" style={{ gap: 22 }}>
            {[[rated, "CVEs with an ExPRT rating"], [st.by_exprt.CRITICAL ?? 0, "ExPRT Critical"], [st.actively_used, "Actively used in the wild"], [st.telecom_actor_cves, "Used by telecom-targeting actors"]].map(([n, l]) => (
              <div key={String(l)} className="col" style={{ gap: 1, minWidth: 110 }}><span style={{ fontSize: 20, fontWeight: 600 }}>{Number(n).toLocaleString()}</span><span className="muted small">{l}</span></div>
            ))}
            {coverage != null && <div className="col" style={{ gap: 1, minWidth: 110 }}><span style={{ fontSize: 20, fontWeight: 600 }}>{coverage}%</span><span className="muted small">of scanned CVEs covered ({st.scan_cves_covered.toLocaleString()} / {st.scan_cves.toLocaleString()})</span></div>}
          </div>
          {syncState?.error && <span className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Last error: {syncState.error}</span>}
          {(syncState?.notes ?? []).map((n) => <span key={n} className="small muted"><Icon name="info" size={13} /> {n}</span>)}
          <div className="col" style={{ gap: 4, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
            <span className="small strong">Sensor hosts</span>
            {!st.hosts || st.hosts.status === "never" ? <span className="small muted">Not read yet. Sync now reads the sensor hosts (needs the Hosts: Read scope).</span>
              : st.hosts.status === "failed" ? <span className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Could not read the sensor hosts: {st.hosts.error} Add the Hosts: Read scope to the API client.</span>
              : <>
                <div className="row wrap" style={{ gap: 22 }}>
                  {([[st.hosts.sensor_hosts, "Sensor hosts"], [st.hosts.sensor_hosts_seen_recently, "Seen in the last 7 days"],
                    [st.hosts.assets_with_sensor, `Assets with a sensor${st.hosts.coverage_percent != null ? ` (${st.hosts.coverage_percent}%)` : ""}`],
                    [st.hosts.assets_without_sensor, "Assets without a sensor"], [st.hosts.contained, "Contained"], [st.hosts.stale_sensors, "Stale sensors (no EDR credit)"]] as [number | undefined, string][])
                    .filter(([n]) => n != null).map(([n, l]) => (
                      <div key={l} className="col" style={{ gap: 1, minWidth: 110 }}><span style={{ fontSize: 18, fontWeight: 600 }}>{Number(n).toLocaleString()}</span><span className="muted small">{l}</span></div>
                    ))}
                </div>
                <span className="muted small">Each matched asset shows its sensor status, last seen and version. When every affected asset has a working sensor, the score gets the EDR discount; a sensor not seen for 7 days gets none.{st.hosts.sensors_not_in_inventory ? ` ${st.hosts.sensors_not_in_inventory.toLocaleString()} sensor hosts are not in the inventory.` : ""}</span>
              </>}
          </div>
          <div className="col" style={{ gap: 4, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
            <span className="small strong">Spotlight findings</span>
            <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
              <span className="small">Import CrowdStrike's own detections as vulnerabilities into</span>
              <select className="select sm" value={st.ingest_settings?.default_lob_id ?? ""} disabled={!admin || !live || running} onChange={(e) => void saveLob(e.target.value)} aria-label="Line of business for Spotlight findings">
                <option value="">Do not import</option>
                {lobs.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
              </select>
            </div>
            {st.ingest?.status === "failed" && <span className="small" style={{ color: "var(--crit)" }}><Icon name="alert" size={13} /> Last import failed: {st.ingest.error}</span>}
            {st.ingest?.status === "running" && st.ingest.phase && <span className="small muted"><Icon name="refresh" size={13} /> {
              st.ingest.phase === "hosts" ? "Reading the sensor hosts…"
                : st.ingest.phase === "detections" ? `Reading Spotlight detections: ${(st.ingest.detections ?? 0).toLocaleString()} so far${st.ingest.sensor_hosts ? ` on ${st.ingest.sensor_hosts.toLocaleString()} sensor hosts` : ""}…`
                  : st.ingest.phase === "importing" ? `Importing ${(st.ingest.detections ?? 0).toLocaleString()} detections${st.ingest.importing ? ` into ${st.ingest.importing}` : ""}…`
                    : "Saving CrowdStrike ratings…"}</span>}
            {st.ingest?.status === "complete" && <span className="small muted">Last import{st.ingest.mode === "incremental" ? ` (changes on ${(st.ingest.changed_hosts ?? 0).toLocaleString()} hosts${st.ingest.closed_detections ? `, ${st.ingest.closed_detections.toLocaleString()} closed by Falcon` : ""})` : ""}: {(st.ingest.detections ?? 0).toLocaleString()} detections on {(st.ingest.sensor_hosts ?? 0).toLocaleString()} sensor hosts{st.ingest.finished_at ? `, ${new Date(st.ingest.finished_at).toLocaleString()}` : ""}.</span>}
            {st.ingest?.status === "complete" && st.ingest.complete === false && <span className="small" style={{ color: "var(--high)" }}><Icon name="alert" size={13} /> Not every detection could be read, so this import closed nothing. {(st.ingest.notes ?? []).join(" ")}</span>}
          </div>
          {testMsg && <span className="small" style={{ color: testMsg.ok ? "var(--low)" : "var(--crit)" }}><Icon name={testMsg.ok ? "checkCircle" : "alert"} size={13} /> {testMsg.detail}</span>}
        </div>
      )}
    </Section>
  );
}

/* ------------------------------------------------------------------ every prioritization input */
const INPUTS: { name: string; brand?: string; kind: string; usedFor: string; where?: string }[] = [
  { name: "CrowdStrike ExPRT", brand: "crowdstrike", kind: "Threat rating", usedFor: "Threat rating (Critical / High / Medium / Low) and exploit status. Actively used is never below High.", where: "/integrations/crowdstrike" },
  { name: "CrowdStrike sensor", brand: "crowdstrike", kind: "Host EDR", usedFor: "EDR discount when every affected asset has a working sensor; a sensor not seen for 7 days or in reduced functionality mode gets none.", where: "/integrations/crowdstrike" },
  { name: "CISA KEV", kind: "Known exploited", usedFor: "Rated Critical when CrowdStrike has no rating; floors the bucket at High." },
  { name: "VulnCheck KEV", kind: "Known exploited", usedFor: "Same as KEV, wider catalog (only with an API key)." },
  { name: "FIRST EPSS", kind: "Exploit probability", usedFor: "Threat rating when CrowdStrike has no rating: EPSS 10%+ is High, 1%+ Medium." },
  { name: "NVD CVSS", kind: "Severity", usedFor: "CVSS v3 when the scanner gives none; places a rating within its band; CVSS 9+ is High." },
  { name: "ExploitDB, Metasploit, Nuclei", kind: "Weaponized exploit", usedFor: "Public rating High (Critical with CVSS 9+); floors severe CVEs at High." },
  { name: "PoC-in-GitHub, trickest", kind: "Proof of concept", usedFor: "Public rating Medium (High with CVSS 7+)." },
  { name: "CIRCL", kind: "References", usedFor: "Advisory and PoC links shown with the vulnerability." },
  { name: "Tenable fields", brand: "tenable", kind: "Scanner", usedFor: "Exploit? and Exploit Frameworks count as exploit evidence; VPR 9+ is High, 7+ Medium (public rating only)." },
  { name: "Telecom intel catalog", kind: "Telecom context", usedFor: "CVEs used against operators rank with KEV; weak-configuration patterns are Medium." },
  { name: "Vendor advisories", kind: "Advisories", usedFor: "Affected products and fixed versions; exploited-in-the-wild statements count as active exploitation.", where: "/vulnerabilities/advisories" },
  { name: "Node criticality, blast radius", kind: "Context", usedFor: "Amplify a threat (threat gate); capped so a low threat never reaches High.", where: "/configure/risk" },
];
export function PrioritizationInputs() {
  return (
    <Section title="What prioritization uses" icon="layers" sub="Every input to the 0-100 risk score and what it is used for. CrowdStrike decides the threat rating when it rates a CVE; the public inputs decide it otherwise.">
      <table className="lv-table">
        <thead><tr><th>Input</th><th>Kind</th><th>Used for</th></tr></thead>
        <tbody>
          {INPUTS.map((i) => (
            <tr key={i.name}>
              <td className="strong" style={{ whiteSpace: "nowrap" }}><span className="row" style={{ gap: 6 }}>{i.brand && <BrandIcon name={i.brand} size={14} />}{i.where ? <Link className="link" to={i.where}>{i.name}</Link> : i.name}</span></td>
              <td className="small muted" style={{ whiteSpace: "nowrap" }}>{i.kind}</td>
              <td className="small">{i.usedFor}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}
