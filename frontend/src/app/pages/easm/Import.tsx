import { useMemo, useState } from "react";
import { PageHeader, Field, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { uid } from "../../data/store";
import { findingsSlice, hostsSlice, logEa, hostIdFor, CATEGORIES, type EaFinding, type EaSev, type Category } from "../../data/easm";
import { easmFetch, reloadRemote } from "../../live/easm";
import { useColl, useEaMode } from "./store";
import { EaFrame } from "./frame";
import { ESelect, Sev, fmtN } from "./common";
import { useSrv, OpsStats, Ago } from "./opsKit";

/* ---------------------------------------------------------------- formats (server: IMPORT_FORMATS in backend/app/easm/server.py) */
const DEMO_FORMATS = [
  { key: "nessus-csv", label: "Nessus CSV" }, { key: "nessus-xml", label: "Nessus .nessus (XML)" }, { key: "openvas-csv", label: "OpenVAS / Greenbone CSV" },
  { key: "qualys-csv", label: "Qualys CSV" }, { key: "generic-csv", label: "Other CSV (columns matched by name)" },
];
const HINT: Record<string, string> = {
  "nessus-csv": "Nessus CSV export (Host, Port, Name, Risk, CVE, CVSS, Plugin Output, Solution).",
  "nessus-xml": ".nessus XML export from Nessus or Tenable.",
  "openvas-csv": "OpenVAS / Greenbone CSV results (IP, Port, NVT Name, Severity, CVEs, Specific Result, Solution).",
  "qualys-csv": "Qualys VM CSV (IP, Port, QID Title, Severity, CVE ID, CVSS, Results, Solution).",
  "generic-csv": "Any CSV with ip, port, name, severity, cve, cvss, output and solution columns.",
};

interface Parsed { ip: string; port?: number; name: string; vulnId: string; severity: EaSev; cvss: number; output: string; solution: string }
interface ImportRun { id: string; at: string; source: string; file: string; hosts: number; findings: number; skipped?: number; bad?: number; ok: boolean; detail: string }

const sevFrom = (v: string | number): EaSev => {
  const s = String(v).toLowerCase().trim();
  if (["4", "critical", "urgent", "5"].includes(s)) return "critical";
  if (["3", "high", "serious"].includes(s)) return "high";
  if (["2", "medium", "moderate"].includes(s)) return "medium";
  if (["1", "low", "minimal"].includes(s)) return "low";
  const n = Number(s); if (!Number.isNaN(n) && n > 0) return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : "low";
  return "info";
};
function parseCsvText(text: string): Record<string, string>[] {
  const rows: string[][] = []; let cur: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; continue; }
    if (c === '"') q = true; else if (c === ",") { cur.push(cell); cell = ""; } else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; cur.push(cell); rows.push(cur); cur = []; cell = ""; } else cell += c;
  }
  if (cell || cur.length) { cur.push(cell); rows.push(cur); }
  const head = (rows.shift() ?? []).map((h) => h.trim().toLowerCase());
  return rows.filter((r) => r.some((x) => x.trim())).map((r) => Object.fromEntries(head.map((h, i) => [h, (r[i] ?? "").trim()])));
}
const pick = (r: Record<string, string>, ...keys: string[]) => { for (const k of keys) { const v = r[k]; if (v) return v; } return ""; };
/** Local preview of what an export holds. The server has its own parser per template; this one only previews. */
export function parseImport(fmt: string, text: string): { rows: Parsed[]; info: number; error?: string } {
  try {
    if (fmt === "nessus-xml" || text.trim().startsWith("<")) {
      if (typeof DOMParser === "undefined") return { rows: [], info: 0, error: "XML parsing is not available here" };
      const doc = new DOMParser().parseFromString(text, "application/xml");
      if (doc.querySelector("parsererror")) return { rows: [], info: 0, error: "This is not valid .nessus XML" };
      const out: Parsed[] = []; let info = 0;
      doc.querySelectorAll("ReportHost").forEach((h) => {
        const ip = h.querySelector('tag[name="host-ip"]')?.textContent || h.getAttribute("name") || "";
        h.querySelectorAll("ReportItem").forEach((it) => {
          const sev = Number(it.getAttribute("severity") || 0); if (!sev) { info++; return; }
          const cve = it.querySelector("cve")?.textContent;
          out.push({ ip, port: Number(it.getAttribute("port")) || undefined, name: it.getAttribute("pluginName") || "Nessus finding", vulnId: cve || `nessus-${it.getAttribute("pluginID")}`, severity: sevFrom(sev), cvss: Number(it.querySelector("cvss3_base_score")?.textContent || it.querySelector("cvss_base_score")?.textContent || 0), output: (it.querySelector("plugin_output")?.textContent || "").slice(0, 2000), solution: it.querySelector("solution")?.textContent || "" });
        });
      });
      return { rows: out, info };
    }
    const recs = parseCsvText(text);
    if (!recs.length) return { rows: [], info: 0, error: "No rows found. The first line must be a header." };
    const all = recs.map((r): Parsed => {
      const cve = pick(r, "cve", "cves", "cve id", "cve_id").split(/[,\s]+/)[0];
      const sev = pick(r, "risk", "severity", "threat", "level", "sev");
      return { ip: pick(r, "host", "ip", "ip address", "asset ip", "address"), port: Number(pick(r, "port").replace(/\D.*$/, "")) || undefined, name: pick(r, "name", "title", "nvt name", "vulnerability", "plugin name", "qid title") || "Imported finding", vulnId: cve || pick(r, "plugin id", "qid", "nvt oid", "id") || "imported", severity: sevFrom(sev || pick(r, "cvss", "cvss score", "cvss3 base score")), cvss: Number(pick(r, "cvss", "cvss score", "cvss v3.0 base score", "cvss3 base score", "cvss_base")) || 0, output: pick(r, "plugin output", "results", "specific result", "output", "description", "summary").slice(0, 2000), solution: pick(r, "solution", "remediation", "fix") };
    }).filter((p) => p.ip);
    const rows = all.filter((p) => p.severity !== "info");
    return { rows, info: all.length - rows.length };
  } catch (e) { return { rows: [], info: 0, error: e instanceof Error ? e.message : String(e) }; }
}
const CAT_FOR = (name: string): Category => /tls|ssl|cipher|crypt/i.test(name) ? "Weak cryptography" : /header|hsts|x-frame|csp/i.test(name) ? "Security headers" : /disclos|banner|version|leak/i.test(name) ? "Information disclosure" : /default|config|anonymous/i.test(name) ? "Misconfiguration" : CATEGORIES[0];

/** The import panel: used by the Import page and by Scans → Import results. */
export function ImportPanel() {
  const toast = useToast();
  const mode = useEaMode();
  const remote = mode === "remote";
  const targets = useColl("targets").rows;
  const fm = useSrv<{ formats: { key: string; label: string }[] }>(remote ? "/import/formats" : null);
  const formats = remote ? fm.data?.formats ?? [] : DEMO_FORMATS;
  const [fmt, setFmt] = useState("nessus-csv");
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const [seed, setSeed] = useState("");
  const [busy, setBusy] = useState<"file" | "nessus" | null>(null);
  const [drag, setDrag] = useState(false);
  const [ips, setIps] = useState("");
  const [runs, setRuns] = useState<ImportRun[]>([]);
  const parsed = useMemo(() => (text.trim() ? parseImport(fmt, text) : { rows: [] as Parsed[], info: 0 }), [fmt, text]);
  const hostsN = useMemo(() => new Set(parsed.rows.map((p) => p.ip)).size, [parsed.rows]);
  const onFile = (f?: File) => {
    if (!f) return;
    if (f.size > 20 * 1024 * 1024) return toast("That file is over 20 MB. Split the export and import it in parts.", "alert");
    const rd = new FileReader();
    rd.onload = () => { const t = String(rd.result ?? ""); setText(t); setName(f.name); if (/\.nessus$|\.xml$/i.test(f.name) || t.trim().startsWith("<")) setFmt("nessus-xml"); };
    rd.onerror = () => toast("Could not read that file", "alert");
    rd.readAsText(f);
  };
  const record = (r: Omit<ImportRun, "id" | "at">) => setRuns((l) => [{ ...r, id: uid("imp"), at: new Date().toISOString() }, ...l].slice(0, 20));
  const doImport = async () => {
    setBusy("file");
    if (remote) {
      const r = await easmFetch<{ ok?: boolean; hosts?: number; findings?: number; informational_skipped?: number; unreadable_rows?: number }>("/import/nessus", { method: "POST", body: { format: fmt, content: text, target_id: seed ? Number(seed) : undefined }, timeoutSec: 600 });
      setBusy(null);
      const label = formats.find((f) => f.key === fmt)?.label ?? fmt;
      if (!r.ok) { record({ source: label, file: name || "pasted text", hosts: 0, findings: 0, ok: false, detail: r.error ?? "Import failed" }); return toast(r.error ?? "Import failed", "alert"); }
      const d = r.data ?? {};
      record({ source: label, file: name || "pasted text", hosts: d.hosts ?? 0, findings: d.findings ?? 0, skipped: d.informational_skipped, bad: d.unreadable_rows, ok: true, detail: "Imported" });
      reloadRemote("findings", "hosts", "ports");
      toast(`Imported ${fmtN(d.findings ?? 0)} finding(s) on ${fmtN(d.hosts ?? 0)} host(s)`, "check");
      setText(""); setName("");
      return;
    }
    const now = new Date().toISOString();
    const hosts = hostsSlice.get();
    const newHosts = [...new Set(parsed.rows.map((p) => p.ip))].filter((ip) => !hosts.some((h) => h.ip === ip && h.surface === "external"));
    hostsSlice.set((l) => [...l, ...newHosts.map((ip) => ({ id: hostIdFor(ip), ip, targetId: seed, surface: "external" as const, hostname: "", os: "", up: true, firstSeen: now, lastSeen: now, risk: 40, asn: "", asnHolder: "", netname: "", country: "", org: "", watched: false, tags: ["imported"], attribution: "unverified" as const, intel: {}, role: "imported" }))]);
    const engine = fmt.split("-")[0];
    const added: EaFinding[] = parsed.rows.map((p) => ({ id: `f-imp-${uid()}`, hostId: hostIdFor(p.ip), ip: p.ip, port: p.port, vulnId: p.vulnId, name: p.name, severity: p.severity, cvss: p.cvss, epss: 0, kev: false, category: CAT_FOR(p.name), engines: [engine], verdict: "Active", status: "open", baselined: false, firstSeen: now, lastSeen: now, evidence: { matched: `${p.ip}${p.port ? ":" + p.port : ""}`, output: p.output }, remediation: p.solution || "See the scanner's solution text.", references: p.vulnId.startsWith("CVE-") ? [`https://nvd.nist.gov/vuln/detail/${p.vulnId}`] : [] }));
    findingsSlice.set((l) => [...added, ...l]);
    logEa("import", `${fmt}: ${added.length} findings`);
    record({ source: DEMO_FORMATS.find((f) => f.key === fmt)?.label ?? fmt, file: name || "pasted text", hosts: hostsN, findings: added.length, skipped: parsed.info, ok: true, detail: "Imported (demo)" });
    toast(`Imported ${added.length} finding(s)${newHosts.length ? ` and ${newHosts.length} new host(s)` : ""}`, "check");
    setText(""); setName(""); setBusy(null);
  };
  const pullNessus = async () => {
    const list = ips.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
    setBusy("nessus");
    const r = await easmFetch<{ hosts?: number; findings?: number; message?: string }>("/nessus/import-results", { method: "POST", body: { ips: list, target_id: seed ? Number(seed) : undefined }, timeoutSec: 900 });
    setBusy(null);
    if (!r.ok) { record({ source: "Nessus (connected)", file: list.length ? `${list.length} address(es)` : "all completed scans", hosts: 0, findings: 0, ok: false, detail: r.error ?? "Failed" }); return toast(r.error ?? "Could not pull from Nessus", "alert"); }
    record({ source: "Nessus (connected)", file: list.length ? `${list.length} address(es)` : "all completed scans", hosts: r.data?.hosts ?? 0, findings: r.data?.findings ?? 0, ok: true, detail: r.data?.message ?? "Imported" });
    reloadRemote("findings", "hosts", "ports");
    toast(r.data?.message ?? "Imported from Nessus", "check");
  };
  const last = runs.find((x) => x.ok);
  return (
    <div className="col" style={{ gap: 14 }}>
      <OpsStats items={[
        { key: "rows", label: "Ready to import", value: fmtN(parsed.rows.length), sub: text.trim() ? `${hostsN} host(s) · ${parsed.info} informational row(s) skipped` : "Load an export below", icon: "upload" },
        { key: "crit", label: "Critical and high", value: fmtN(parsed.rows.filter((p) => p.severity === "critical" || p.severity === "high").length), tone: parsed.rows.some((p) => p.severity === "critical") ? "crit" : undefined, sub: "in the loaded file", icon: "bug" },
        { key: "last", label: "Last import", value: last ? fmtN(last.findings) : "—", sub: last ? <>{last.source} · <Ago at={last.at} /></> : "Nothing imported in this session", icon: "download" },
        { key: "runs", label: "Imports this session", value: fmtN(runs.length), sub: runs.some((x) => !x.ok) ? `${runs.filter((x) => !x.ok).length} failed` : "all succeeded", tone: runs.some((x) => !x.ok) ? "warn" : undefined, icon: "list" },
      ]} />
      <div className="ea-grid-2-1">
        <div className="card"><div className="card-head"><h3>Import a scanner export</h3></div><div className="card-body col" style={{ gap: 12 }}>
          <div className="grid g2">
            <Field label="Template">{remote && fm.loading && !formats.length ? <span className="small muted">Loading formats…</span> : <ESelect value={fmt} onChange={setFmt} options={formats.map((f) => ({ value: f.key, label: f.label }))} />}</Field>
            <Field label="Attach new hosts to seed" hint="Optional. Otherwise they land on the external surface."><ESelect value={seed} onChange={setSeed} placeholder="No seed" options={[{ value: "", label: "No seed" }, ...targets.map((t) => ({ value: t.id, label: `${t.label} (${t.value})` }))]} /></Field>
          </div>
          {fm.error && <div className="small" style={{ color: "var(--crit)" }}>Could not load the import formats: {fm.error}</div>}
          <label className={`ea-drop ${drag ? "on" : ""}`} onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={(e) => { e.preventDefault(); setDrag(false); onFile(e.dataTransfer.files?.[0]); }}>
            <Icon name="upload" size={20} />
            <span className="small"><b>Drop a file here</b> or click to choose (.nessus, .xml, .csv, up to 20 MB)</span>
            {name && <span className="small mono ellipsis" style={{ maxWidth: 360 }}>{name}</span>}
            <input type="file" hidden accept=".nessus,.xml,.csv,.txt" onChange={(e) => { onFile(e.target.files?.[0]); e.target.value = ""; }} />
          </label>
          <Field label="Or paste the export" hint={HINT[fmt] ?? ""}><textarea className="textarea mono" rows={8} value={text} onChange={(e) => { setText(e.target.value); setName(""); }} placeholder={'Host,Port,Name,Risk,CVE,CVSS\n203.0.113.5,443,"Apache HTTP Server < 2.4.60",High,CVE-2024-38476,9.8'} /></Field>
          {parsed.error && <div className="callout warn small"><Icon name="alert" size={14} /> {parsed.error}</div>}
          <div className="row wrap"><span className="small muted">{text.trim() ? `${fmtN(parsed.rows.length)} finding(s) on ${hostsN} host(s) in the preview. The server parses the file with the template you picked.` : "Nothing loaded yet."}</span><span className="spacer" />
            {text && <button className="btn" onClick={() => { setText(""); setName(""); }}>Clear</button>}
            <button className="btn primary" disabled={!text.trim() || busy !== null || (!remote && !parsed.rows.length)} onClick={() => void doImport()}><Icon name="download" size={14} />{busy === "file" ? "Importing…" : "Import"}</button></div>
        </div></div>
        <div className="col" style={{ gap: 14, minWidth: 0 }}>
          <div className="card"><div className="card-head"><h3>Pull from the connected Nessus</h3></div><div className="card-body col" style={{ gap: 10 }}>
            <div className="small muted">Reads the completed scans in your Nessus and imports their hosts, ports and findings. No scan is launched. Works on editions that block API scan creation.</div>
            {remote ? <>
              <Field label="Limit to these addresses" hint="Optional. One per line or comma-separated. Empty imports every host from completed scans."><textarea className="textarea mono" rows={3} value={ips} onChange={(e) => setIps(e.target.value)} placeholder="203.0.113.5" /></Field>
              <div className="row"><span className="spacer" /><button className="btn" disabled={busy !== null} onClick={() => void pullNessus()}><Icon name="refresh" size={14} />{busy === "nessus" ? "Importing from Nessus…" : "Import from Nessus"}</button></div>
            </> : <div className="callout info small"><Icon name="info" size={14} /> Available with the console backend and a configured Nessus connector.</div>}
          </div></div>
          <div className="card"><div className="card-head"><h3>Preview</h3><span className="small muted">first 50 rows</span></div><div className="card-body" style={{ padding: 0 }}>
            {parsed.rows.length ? (
              <div className="ea-tbl-scroll" style={{ maxHeight: 360 }}><table className="tbl"><thead><tr><th>Severity</th><th>Target</th><th>Finding</th></tr></thead>
                <tbody>{parsed.rows.slice(0, 50).map((p, i) => <tr key={i}><td><Sev s={p.severity} /></td><td className="mono small">{p.ip}{p.port ? `:${p.port}` : ""}</td><td className="small"><div className="ellipsis" style={{ maxWidth: 260 }} title={p.name}>{p.name}</div><div className="faint mono">{p.vulnId}</div></td></tr>)}</tbody></table></div>
            ) : <div className="ea-empty-sm">Imported findings join the inventory tagged with the scanner they came from, so you can filter them in Exposures.</div>}
          </div></div>
        </div>
      </div>
      <div className="card"><div className="card-head"><h3>Import results</h3><span className="small muted">this session</span></div><div className="card-body" style={{ padding: 0 }}>
        {runs.length ? (
          <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th>When</th><th>Source</th><th>File</th><th style={{ textAlign: "right" }}>Hosts</th><th style={{ textAlign: "right" }}>Findings</th><th style={{ textAlign: "right" }}>Skipped</th><th>Result</th></tr></thead>
            <tbody>{runs.map((r) => <tr key={r.id}><td className="small"><Ago at={r.at} /></td><td className="small">{r.source}</td><td className="small mono ellipsis" style={{ maxWidth: 220 }} title={r.file}>{r.file}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(r.hosts)}</td><td className="mono" style={{ textAlign: "right" }}>{fmtN(r.findings)}</td>
              <td className="mono small" style={{ textAlign: "right" }} title="Informational rows / unreadable rows">{r.skipped ?? 0}{r.bad ? ` / ${r.bad}` : ""}</td><td><span className={`ea-pill ${r.ok ? "live" : "bad"}`} title={r.detail}>{r.ok ? "Imported" : "Failed"}</span>{!r.ok && <div className="xs" style={{ color: "var(--crit)" }}>{r.detail}</div>}</td></tr>)}</tbody></table></div>
        ) : <div className="ea-empty-sm">No imports yet in this session.</div>}
      </div></div>
    </div>
  );
}

export function ImportPage() {
  return (
    <EaFrame wide>
      <PageHeader title="Import feeds" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Import feeds" }]} />
      <div className="small muted">Bring findings from other scanners into the inventory: upload an export file, or pull completed scans from a connected Nessus.</div>
      <ImportPanel />
    </EaFrame>
  );
}
