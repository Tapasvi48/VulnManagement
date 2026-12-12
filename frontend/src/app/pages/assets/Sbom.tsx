/** Software bill of materials: components across the estate, their licenses and known vulnerabilities. */
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { assetsSlice, ago, SEV_ORDER, useScoredVulns, type ScoredVuln } from "../../data/core";
import { ECOSYSTEMS, licenseRisk, openInSearch, sbomSlice, type SbomComponent } from "../../data/assets";
import { Icon } from "../../ui/icons";
import { copyText, CvssPill, DataTable, Drawer, FilterChip, Kpi, PageHeader, SearchInput, SeverityBadge, toCsv, useToast, type Column } from "../../ui/kit";
import { AssetDrawer } from "../../components/AssetDrawer";
import { VulnDrawer } from "../../components/VulnDrawer";
import { CreateTicketModal } from "../../components/CreateTicketModal";
import { ClassIcon, RiskScore } from "./cells";

type Row = SbomComponent & { vulns: ScoredVuln[]; worst?: ScoredVuln; open: ScoredVuln[] };
const LIC_TONE: Record<string, string> = { copyleft: "crit", weak: "med", permissive: "low", commercial: "violet" };
const LIC_LABEL: Record<string, string> = { copyleft: "Strong copyleft", weak: "Weak copyleft", permissive: "Permissive", commercial: "Commercial" };
const ECO_COLOR: Record<string, string> = { npm: "#dc2626", maven: "#ea580c", pypi: "#2563eb", go: "#0891b2", deb: "#be185d", rpm: "#b91c1c" };

export function useSbomRows(): Row[] {
  const comps = sbomSlice.use();
  const scored = useScoredVulns();
  return useMemo(() => {
    const byProduct = new Map<string, ScoredVuln[]>();
    for (const v of scored) byProduct.set(v.product, [...(byProduct.get(v.product) ?? []), v]);
    return comps.map((c) => {
      const vulns = c.product ? byProduct.get(c.product) ?? [] : [];
      const open = vulns.filter((v) => v.status !== "resolved");
      const worst = open.slice().sort((a, b) => b.score.risk - a.score.risk)[0];
      return { ...c, vulns, open, worst };
    });
  }, [comps, scored]);
}

export function SbomPage() {
  const rows = useSbomRows();
  const toast = useToast();
  const [q, setQ] = useState("");
  const [eco, setEco] = useState<string[]>([]);
  const [lic, setLic] = useState<string[]>([]);
  const [sup, setSup] = useState<string[]>([]);
  const [state, setState] = useState<string[]>([]);
  const [openId, setOpenId] = useState<string | null>(null);
  const filtered = rows.filter((r) =>
    (!q || `${r.name} ${r.version} ${r.purl}`.toLowerCase().includes(q.toLowerCase())) &&
    (!eco.length || eco.includes(r.ecosystem)) &&
    (!lic.length || lic.includes(licenseRisk(r.license))) &&
    (!sup.length || sup.includes(r.supplier)) &&
    (!state.length || state.some((s) => (s === "vulnerable" ? r.open.length > 0 : s === "clean" ? r.open.length === 0 : s === "outdated" ? r.version !== r.latestVersion : s === "direct" ? r.direct : !r.direct))));
  const vulnerable = rows.filter((r) => r.open.length);
  const assetsCovered = new Set(rows.flatMap((r) => r.assetIds)).size;
  const suppliers = [...new Set(rows.map((r) => r.supplier))].sort();

  const cols: Column<Row>[] = [
    { key: "name", header: "Component", sort: (r) => r.name, render: (r) => (
      <div className="row" style={{ gap: 10, maxWidth: 360 }}>
        <span className="as-eco" style={{ background: ECO_COLOR[r.ecosystem] }}>{r.ecosystem.slice(0, 2)}</span>
        <div style={{ minWidth: 0 }}><div className="strong ellipsis" style={{ fontWeight: 550 }}>{r.name}</div><div className="faint xs mono ellipsis">{r.purl}</div></div>
      </div>) },
    { key: "version", header: "Version", sort: (r) => r.version, render: (r) => <span className="row" style={{ gap: 6 }}><span className="mono small">{r.version}</span>{r.version !== r.latestVersion && <span className="faint xs" title={`Latest ${r.latestVersion}`}>↑ {r.latestVersion}</span>}</span> },
    { key: "eco", header: "Ecosystem", sort: (r) => r.ecosystem, render: (r) => <span className="tag">{r.ecosystem}</span> },
    { key: "license", header: "License", sort: (r) => r.license, render: (r) => <span className={`badge tone-${LIC_TONE[licenseRisk(r.license)]}`} title={LIC_LABEL[licenseRisk(r.license)]}>{r.license.length > 26 ? r.license.slice(0, 25) + "…" : r.license}</span> },
    { key: "supplier", header: "Supplier", sort: (r) => r.supplier, render: (r) => <span className="ellipsis" style={{ display: "inline-block", maxWidth: 180, verticalAlign: "middle" }}>{r.supplier}</span> },
    { key: "assets", header: "Assets", align: "right", sort: (r) => r.assetIds.length, render: (r) => <span className="mono small">{r.assetIds.length}</span> },
    { key: "vulns", header: "Vulnerabilities", sort: (r) => r.open.length * 10 + (r.worst ? SEV_ORDER[r.worst.severity] : 0), render: (r) => r.open.length ? <span className="row" style={{ gap: 6 }}><SeverityBadge severity={r.open.slice().sort((a, b) => SEV_ORDER[b.severity] - SEV_ORDER[a.severity])[0].severity} /><span className="mono small">{r.open.length}</span>{r.open.some((v) => v.kev) && <span className="badge tone-crit">KEV</span>}</span> : <span className="muted small">None known</span> },
    { key: "risk", header: "Max risk /100", sort: (r) => r.worst?.score.risk ?? 0, render: (r) => r.worst ? <RiskScore value={r.worst.score.risk} fraction width={44} /> : <span className="faint">—</span> },
    { key: "fix", header: "Fixed in", sort: (r) => r.fixVersion ?? "", render: (r) => r.fixVersion && r.open.length ? <span className="mono small" style={{ color: "var(--low)" }}>{r.fixVersion}</span> : <span className="faint">—</span> },
    { key: "seen", header: "First seen", sort: (r) => r.firstSeen, render: (r) => <span className="muted">{ago(r.firstSeen)}</span> },
  ];

  return (
    <div className="page as-page">
      <PageHeader title="SBOM" crumbs={[{ label: "Assets", to: "/assets" }]} actions={
        <button className="btn sm" onClick={async () => {
          const ok = await copyText(toCsv(filtered.map((r) => ({ name: r.name, version: r.version, ecosystem: r.ecosystem, purl: r.purl, license: r.license, supplier: r.supplier, assets: r.assetIds.length, open_vulnerabilities: r.open.map((v) => v.cve).join(" "), fixed_in: r.fixVersion ?? "" }))));
          toast(ok ? `Copied ${filtered.length} components as CSV` : "Clipboard is blocked here", ok ? "copy" : "alert");
        }}><Icon name="copy" size={14} /> Copy as CSV</button>} />
      <div className="grid g4">
        <Kpi value={rows.length} label="Components" meta={`${ECOSYSTEMS.length} ecosystems · ${suppliers.length} suppliers`} icon="package" tone="neutral" />
        <Kpi value={vulnerable.length} label="Vulnerable components" meta={`${vulnerable.filter((r) => r.open.some((v) => v.kev)).length} with a KEV vulnerability`} icon="bug" tone="crit" onClick={() => setState(["vulnerable"])} />
        <Kpi value={rows.filter((r) => ["copyleft", "commercial"].includes(licenseRisk(r.license))).length} label="License review needed" meta="Strong copyleft or commercial terms" icon="file" tone="med" onClick={() => setLic(["copyleft", "commercial"])} />
        <Kpi value={assetsCovered} label="Assets with an SBOM" meta={`of ${assetsSlice.get().filter((a) => a.class === "UnifiedDevice").length} devices`} icon="server" tone="info" />
      </div>
      <div className="as-tblcard"><DataTable rows={filtered} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setOpenId(r.id)} pageSize={25} initialSort={{ key: "vulns", dir: "desc" }} maxHeight="calc(100vh - 360px)"
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search name, version or purl" />
          <FilterChip label="Ecosystem" options={ECOSYSTEMS.map((e) => ({ value: e, label: e, count: rows.filter((r) => r.ecosystem === e).length }))} selected={eco} onChange={setEco} />
          <FilterChip label="License" options={Object.keys(LIC_LABEL).map((k) => ({ value: k, label: LIC_LABEL[k], count: rows.filter((r) => licenseRisk(r.license) === k).length }))} selected={lic} onChange={setLic} />
          <FilterChip label="Supplier" options={suppliers} selected={sup} onChange={setSup} searchable />
          <FilterChip label="State" options={[{ value: "vulnerable", label: "Has open vulnerabilities" }, { value: "clean", label: "No known vulnerabilities" }, { value: "outdated", label: "Newer version available" }, { value: "direct", label: "Direct dependency" }, { value: "transitive", label: "Transitive dependency" }]} selected={state} onChange={setState} />
          {(q || eco.length || lic.length || sup.length || state.length) ? <button className="btn ghost sm" onClick={() => { setQ(""); setEco([]); setLic([]); setSup([]); setState([]); }}><Icon name="x" size={14} /> Clear</button> : null}
        </>} /></div>
      <ComponentDrawer row={rows.find((r) => r.id === openId) ?? null} onClose={() => setOpenId(null)} />
    </div>
  );
}

function ComponentDrawer({ row, onClose }: { row: Row | null; onClose: () => void }) {
  const assets = assetsSlice.use();
  const toast = useToast();
  const nav = useNavigate();
  const [vulnId, setVulnId] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<string | null>(null);
  const [ticket, setTicket] = useState(false);
  if (!row) return null;
  const used = row.assetIds.map((id) => assets.find((a) => a.id === id)).filter(Boolean) as typeof assets;
  const risk = licenseRisk(row.license);
  const cyclone = { bomFormat: "CycloneDX", specVersion: "1.5", components: [{ type: "library", name: row.name, version: row.version, purl: row.purl, supplier: { name: row.supplier }, licenses: [{ license: { id: row.license } }] }], vulnerabilities: row.open.map((v) => ({ id: v.cve, ratings: [{ score: v.cvss, severity: v.severity.toLowerCase(), method: "CVSSv31" }], affects: [{ ref: row.purl }] })) };
  return (
    <>
      <Drawer open onClose={onClose} wide title={<span className="row" style={{ gap: 10 }}><span className="as-eco" style={{ background: ECO_COLOR[row.ecosystem] }}>{row.ecosystem.slice(0, 2)}</span>{row.name}</span>}
        sub={<span className="row wrap" style={{ gap: 6 }}><span className="tag class">SbomComponent</span><span className="tag mono">{row.version}</span><span className={`badge tone-${LIC_TONE[risk]}`}>{row.license}</span>{row.direct ? <span className="badge outline">Direct</span> : <span className="badge outline">Transitive</span>}</span>}
        actions={<>
          {row.open.length > 0 && <button className="btn sm primary" onClick={() => setTicket(true)}><Icon name="ticket" size={14} /> Create ticket</button>}
          <button className="btn sm" onClick={async () => toast((await copyText(JSON.stringify(cyclone, null, 2))) ? "CycloneDX JSON copied" : "Clipboard is blocked here")}><Icon name="code" size={14} /> Copy CycloneDX</button>
        </>}>
        {row.open.length > 0 && row.fixVersion && (
          <div className="callout warn">
            <Icon name="triangle" size={18} style={{ marginTop: 2 }} />
            <div className="grow"><div className="strong">Upgrade to {row.fixVersion} or later</div><div className="small" style={{ color: "var(--ink-2)" }}>{row.open.length} open vulnerabilit{row.open.length === 1 ? "y" : "ies"} affect {row.name} {row.version} on {row.assetIds.length} assets. The latest release is {row.latestVersion}.</div></div>
          </div>
        )}
        <dl className="kv">
          <dt>Package URL</dt><dd className="mono small">{row.purl}</dd>
          <dt>Supplier</dt><dd>{row.supplier}</dd>
          <dt>License</dt><dd>{row.license} <span className="muted small">· {LIC_LABEL[risk]}</span></dd>
          <dt>Latest version</dt><dd className="mono small">{row.latestVersion}</dd>
          <dt>First seen</dt><dd>{ago(row.firstSeen)}</dd>
          <dt>Maps to product</dt><dd>{row.product ?? <span className="muted">No vulnerability product match</span>}</dd>
        </dl>
        <div>
          <div className="section-label" style={{ marginBottom: 8 }}>Known vulnerabilities ({row.vulns.length})</div>
          {row.vulns.length ? row.vulns.slice().sort((a, b) => b.score.risk - a.score.risk).map((v) => (
            <div key={v.id} className="list-row" onClick={() => setVulnId(v.id)} style={{ opacity: v.status === "resolved" ? 0.55 : 1 }}>
              <SeverityBadge severity={v.severity} /><span className="mono small strong">{v.cve}</span>{v.kev && <span className="badge tone-crit">KEV</span>}
              <span className="grow ellipsis muted small">{v.title}</span><CvssPill score={v.cvss} /><RiskScore value={v.score.risk} fraction width={40} />
            </div>
          )) : <div className="muted small">No vulnerabilities are known for this version.</div>}
        </div>
        <div>
          <div className="row" style={{ marginBottom: 8 }}><span className="section-label grow">Assets using this component ({used.length})</span>
            <button className="link small" onClick={() => { onClose(); openInSearch(row.product ? `FIND UnifiedDevice THAT HAS UnifiedVulnerability WITH product = '${row.product}'` : `FIND UnifiedDevice WITH os = 'Linux'`, nav); }}>Open as query</button></div>
          {used.slice(0, 40).map((a) => (
            <div key={a.id} className="list-row" onClick={() => setAssetId(a.id)}>
              <ClassIcon cls={a.class} /><span className="grow strong" style={{ fontWeight: 500 }}>{a.displayName}</span><span className="muted small">{a.osVersion}</span><span className="tag">{a.lob}</span>
            </div>
          ))}
        </div>
      </Drawer>
      <VulnDrawer vulnId={vulnId} onClose={() => setVulnId(null)} />
      <AssetDrawer assetId={assetId} onClose={() => setAssetId(null)} />
      <CreateTicketModal open={ticket} onClose={() => setTicket(false)} vulnIds={row.open.map((v) => v.id)} assetIds={row.assetIds} defaultTitle={`Upgrade ${row.name} to ${row.fixVersion ?? row.latestVersion}`} />
    </>
  );
}
