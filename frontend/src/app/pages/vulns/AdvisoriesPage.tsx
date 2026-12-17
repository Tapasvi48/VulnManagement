/**
 * Vendor advisories (/vulnerabilities/advisories): what vendors and package ecosystems have
 * published (CSAF providers such as Cisco, Siemens and Red Hat, OSV.dev, GitHub, Microsoft MSRC
 * and PSIRT RSS feeds) and how much of the estate each advisory touches. Matching is by CVE and by
 * vendor/product, never by IP. The drawer shows fixed versions, the fix and workaround, and opens
 * a remediation case from the advisory.
 *
 * Live mode reads GET /api/advisories (and /{id} for the drawer); demo mode shows the seeded
 * advisories in data/advisories.ts matched against the demo vulnerabilities.
 */
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { vulnsSlice, type Vulnerability } from "../../data/core";
import { ADVISORY_SOURCE_LABEL, advisoriesSlice, type Advisory, type AdvisorySeverity, type AdvisorySource } from "../../data/advisories";
import { NewCaseModal } from "../../components/NewCaseModal";
import { TargetedScanModal } from "../../components/TargetedScanModal";
import {
  Callout, CvssPill, DataTable, Drawer, FilterChip, Kpi, PageHeader, PageLoading, SearchInput, SeverityBadge, Spinner, Tag, useToast, type Column,
} from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isLive } from "../../live/sync";
import { useLiveSession } from "../../live/ui";
import * as api from "../../live/api";

const SEVS: AdvisorySeverity[] = ["critical", "high", "medium", "low"];
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const fmtDate = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—");
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const H3 = { fontSize: 14, fontWeight: 600, margin: "0 0 8px" } as const;
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "");

interface Row extends Advisory { vulns: number; openVulns: number; assets: number; lobs: string[] }

/** Demo matching: by CVE, or by vendor and product name. Never by IP. */
export function matchDemo(a: Advisory, vulns: Vulnerability[]): Vulnerability[] {
  const cves = new Set(a.cves);
  const vendor = norm(a.vendor);
  const products = a.products.map((p) => norm(p.product)).filter((p) => p.length > 2);
  return vulns.filter((v) => cves.has(v.cve)
    || (!!v.product && norm(v.vendor) === vendor && products.some((p) => p === norm(v.product))));
}

function fromApi(a: api.ApiAdvisory): Row {
  const sev = (a.severity ?? "").toLowerCase();
  return {
    id: a.id, liveId: a.id, source: (a.source as AdvisorySource), sourceId: a.source_id, vendor: a.vendor ?? "—", title: a.title,
    severity: (SEVS.includes(sev as AdvisorySeverity) ? sev : "medium") as AdvisorySeverity, cvss: a.cvss ?? undefined,
    published: a.published ?? a.updated ?? "", url: a.url ?? undefined, cves: a.cves, exploited: a.exploited,
    products: a.products.map((p) => ({ product: p, affected: [], fixed: [] })),
    vulns: a.matched_vulnerabilities, openVulns: a.matched_open_vulnerabilities, assets: a.matched_assets, lobs: a.matched_lobs,
    fix: a.has_fix ? "Fix available" : undefined, workaround: a.has_workaround ? "Workaround available" : undefined,
  };
}

export function AdvisoriesPage() {
  const live = isLive();
  const session = useLiveSession();
  const admin = !live || session?.user?.role === "admin";
  const nav = useNavigate();
  const toast = useToast();
  const demo = advisoriesSlice.use();
  const vulns = vulnsSlice.use();
  const [liveRows, setLiveRows] = useState<Row[] | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [q, setQ] = useState("");
  const [vendor, setVendor] = useState<string[]>([]);
  const [sev, setSev] = useState<string[]>([]);
  const [source, setSource] = useState<string[]>([]);
  const [matched, setMatched] = useState<string[]>([]);
  const [openId, setOpenId] = useState<string | null>(null);
  const [total, setTotal] = useState<number | null>(null);

  useEffect(() => {
    if (!live) return;
    let alive = true;
    // Every advisory, in keyset pages of 500, so the counts and filters cover the whole list.
    void (async () => {
      try {
        let r = await api.advisories.list({ limit: 500 });
        if (!alive) return;
        let all = r.items.map(fromApi);
        setLiveRows(all); setTotal(r.total); setCursor(r.next_cursor); setLoadError(null);
        while (r.next_cursor && alive && all.length < 50000) {
          r = await api.advisories.list({ limit: 500, after: r.next_cursor });
          if (!alive) return;
          all = [...all, ...r.items.map(fromApi)];
          setLiveRows(all); setCursor(r.next_cursor);
        }
      } catch (e) { if (alive) setLoadError(msg(e)); }
    })();
    return () => { alive = false; };
  }, [live]);

  const demoRows = useMemo<Row[]>(() => (live ? [] : demo.map((a) => {
    const m = matchDemo(a, vulns);
    return {
      ...a, vulns: m.length, openVulns: m.filter((v) => v.status !== "resolved").length,
      assets: new Set(m.flatMap((v) => v.assetIds)).size, lobs: [...new Set(m.map((v) => v.lob))],
    };
  })), [live, demo, vulns]);
  const rows = live ? liveRows ?? [] : demoRows;

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    try {
      const r = await api.advisories.list({ after: cursor, limit: 500 });
      setLiveRows((prev) => [...(prev ?? []), ...r.items.map(fromApi)]); setCursor(r.next_cursor);
    } catch (e) { toast(msg(e), "alert"); } finally { setLoadingMore(false); }
  };

  const syncNow = async () => {
    if (!live) { toast("Demo data: advisories are seeded, nothing to sync", "info"); return; }
    setSyncing(true);
    try { await api.advisories.sync(); toast("Advisory sync started; new advisories appear here when it finishes", "refresh"); }
    catch (e) { toast(msg(e), "alert"); } finally { setSyncing(false); }
  };

  const vendors = useMemo(() => [...new Set(rows.map((r) => r.vendor))].sort(), [rows]);
  const sources = useMemo(() => [...new Set(rows.map((r) => r.source))], [rows]);
  const needle = q.trim().toLowerCase();
  const filtered = rows.filter((r) =>
    (!vendor.length || vendor.includes(r.vendor))
    && (!sev.length || sev.includes(r.severity))
    && (!source.length || source.includes(r.source))
    && (!matched.length || matched.includes(r.vulns > 0 ? "yes" : "no"))
    && (!needle || [r.title, r.sourceId, r.vendor, ...r.cves, ...r.products.map((p) => p.product)].some((s) => s.toLowerCase().includes(needle))));

  const kpi = {
    total: rows.length,
    matched: rows.filter((r) => r.vulns > 0).length,
    exploited: rows.filter((r) => r.exploited && r.vulns > 0).length,
    assets: rows.reduce((n, r) => n + r.assets, 0),
  };

  const cols: Column<Row>[] = [
    { key: "vendor", header: "Vendor", width: 150, sort: (r) => r.vendor, render: (r) => <span className="strong">{r.vendor}</span> },
    {
      key: "title", header: "Advisory", sort: (r) => r.title, render: (r) => (
        <div style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: 6 }}>
            <span className="strong ellipsis">{r.title}</span>
            {r.exploited && <Tag tone="crit">Exploited</Tag>}
          </div>
          <div className="muted small mono">{r.sourceId} · {ADVISORY_SOURCE_LABEL[r.source] ?? r.source}</div>
        </div>
      ),
    },
    { key: "sev", header: "Severity", width: 110, sort: (r) => SEV_RANK[r.severity] * 100 + (r.cvss ?? 0), render: (r) => <span className="row" style={{ gap: 6 }}><SeverityBadge severity={cap(r.severity)} />{r.cvss != null && <CvssPill score={r.cvss} />}</span> },
    { key: "cves", header: "CVEs", width: 170, sort: (r) => r.cves.length, render: (r) => <span className="mono small">{r.cves.slice(0, 2).join(", ")}{r.cves.length > 2 ? ` +${r.cves.length - 2}` : ""}{!r.cves.length && "—"}</span> },
    {
      key: "assets", header: "Matched assets", width: 130, align: "right", sort: (r) => r.assets * 10000 + r.vulns,
      render: (r) => r.vulns ? <span title={`${r.vulns} vulnerabilit${r.vulns === 1 ? "y" : "ies"} (${r.openVulns} open)`}><b>{r.assets.toLocaleString()}</b> <span className="muted small">· {r.vulns} vuln{r.vulns === 1 ? "" : "s"}</span></span> : <span className="muted">—</span>,
    },
    { key: "published", header: "Published", width: 120, sort: (r) => r.published, render: (r) => <span className="small">{fmtDate(r.published)}</span> },
  ];

  const openRow = rows.find((r) => r.id === openId) ?? null;

  return (
    <div className="page">
      <PageHeader title="Vendor advisories" crumbs={[{ label: "Vulnerabilities", to: "/vulnerabilities" }, { label: "Advisories" }]}
        actions={admin ? <button className="btn" disabled={syncing} onClick={() => void syncNow()}>{syncing ? <Spinner size="sm" /> : <Icon name="refresh" size={15} />}{syncing ? "Starting…" : "Sync advisories"}</button> : undefined} />
      {loadError && <Callout tone="warn" title="Could not load advisories">{loadError}</Callout>}
      <div className="grid g4" style={{ marginBottom: 16 }}>
        <Kpi value={kpi.total.toLocaleString()} label="Advisories" icon="file" />
        <Kpi value={kpi.matched.toLocaleString()} label="Affect the estate" icon="target" tone="high" onClick={() => setMatched(["yes"])} />
        <Kpi value={kpi.exploited.toLocaleString()} label="Vendor says exploited, in estate" icon="bolt" tone="crit" />
        <Kpi value={kpi.assets.toLocaleString()} label="Asset matches across advisories" icon="server" />
      </div>
      <DataTable rows={filtered} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => setOpenId(r.id)}
        initialSort={{ key: "published", dir: "desc" }}
        empty={live && liveRows === null && !loadError ? <PageLoading compact label="Loading advisories…" /> : undefined}
        footerExtra={live && cursor ? <span className="row small muted" style={{ gap: 8 }}><span className="lv-spin" />Loading all advisories: {(liveRows?.length ?? 0).toLocaleString()}{total != null ? ` of ${total.toLocaleString()}` : ""}<button className="btn ghost sm" disabled={loadingMore} onClick={() => void loadMore()}>Next page</button></span> : undefined}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search title, CVE, product…" style={{ width: 260 }} />
          <FilterChip label="Vendor" options={vendors} selected={vendor} onChange={setVendor} searchable />
          <FilterChip label="Severity" options={SEVS.map((s) => ({ value: s, label: cap(s) }))} selected={sev} onChange={setSev} />
          <FilterChip label="Source" options={sources.map((s) => ({ value: s, label: ADVISORY_SOURCE_LABEL[s] ?? s }))} selected={source} onChange={setSource} />
          <FilterChip label="In estate" single options={[{ value: "yes", label: "Matches the estate" }, { value: "no", label: "No match" }]} selected={matched} onChange={setMatched} />
        </>} />
      <AdvisoryDrawer row={openRow} onClose={() => setOpenId(null)} onCase={(id) => nav(`/remediation/cases/${id}`)} />
    </div>
  );
}

function AdvisoryDrawer({ row, onClose, onCase }: { row: Row | null; onClose: () => void; onCase: (caseId: string) => void }) {
  const live = isLive();
  const vulns = vulnsSlice.use();
  const nav = useNavigate();
  const [detail, setDetail] = useState<api.ApiAdvisoryDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [caseOpen, setCaseOpen] = useState(false);
  const [scanOpen, setScanOpen] = useState(false);

  useEffect(() => {
    setDetail(null); setError(null);
    if (!live || !row) return;
    let alive = true;
    api.advisories.detail(row.id).then((d) => { if (alive) setDetail(d); }).catch((e) => { if (alive) setError(msg(e)); });
    return () => { alive = false; };
  }, [live, row?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!row) return null;
  const products = live
    ? (detail?.product_details ?? []).map((p) => ({ product: [p.vendor, p.product].filter(Boolean).join(" "), affected: p.affected ?? [], fixed: p.fixed ?? [] }))
    : row.products;
  const fix = live ? detail?.fix : row.fix;
  const workaround = live ? detail?.workaround : row.workaround;
  const summary = live ? detail?.summary : row.summary;
  const matches: { id: string; name: string; lob: string; product: string; how: string; open: boolean }[] = live
    ? (detail?.vulnerability_items ?? []).map((v) => ({ id: v.id, name: v.vulnerability_name, lob: v.lob ?? "—", product: [v.software_product, v.software_version].filter(Boolean).join(" "), how: v.match_kind === "cve" ? "CVE" : "Product", open: v.solution_status !== "resolved" }))
    : matchDemo(row, vulns).map((v) => ({ id: v.id, name: v.title, lob: v.lob, product: [v.vendor, v.product].filter(Boolean).join(" "), how: row.cves.includes(v.cve) ? "CVE" : "Product", open: v.status !== "resolved" }));
  const fixedAll = [...new Set(products.flatMap((p) => p.fixed))];

  return (
    <Drawer open onClose={onClose} wide title={row.title}
      sub={<span className="row wrap" style={{ gap: 6 }}><span className="mono">{row.sourceId}</span>· {row.vendor} · {ADVISORY_SOURCE_LABEL[row.source] ?? row.source} · published {fmtDate(row.published)}</span>}
      actions={<>
        <button className="btn" disabled={!live && !matches.some((m) => m.open)} title="Ask Tenable to rescan the hosts that carry it or run the product" onClick={() => setScanOpen(true)}><Icon name="refresh" size={15} />Run Tenable scan</button>
        <button className="btn primary" onClick={() => setCaseOpen(true)}><Icon name="folderOpen" size={15} />Create case</button>
      </>}>
      <div className="col" style={{ gap: 16 }}>
        {error && <Callout tone="warn" title="Could not load the advisory">{error}</Callout>}
        <div className="row wrap" style={{ gap: 8 }}>
          <SeverityBadge severity={cap(row.severity)} />
          {row.cvss != null && <CvssPill score={row.cvss} />}
          {row.exploited && <Tag tone="crit"><Icon name="bolt" size={12} /> Vendor says exploited</Tag>}
          {row.cves.map((c) => <Tag key={c} className="mono">{c}</Tag>)}
        </div>
        {row.exploited && (
          <Callout tone="warn" title="Exploitation stated by the vendor">
            The advisory explicitly says this is exploited, so matching vulnerabilities count it as confirmed-exploitation evidence in their priority (weights unchanged).
          </Callout>
        )}
        {summary && <p style={{ margin: 0 }}>{summary}</p>}

        <section>
          <h3 style={H3}>Fixed versions</h3>
          {products.length ? (
            <table className="lv-table">
              <thead><tr><th>Product</th><th>Affected</th><th>Fixed in</th></tr></thead>
              <tbody>{products.map((p, i) => (
                <tr key={i}><td className="strong">{p.product || "—"}</td><td className="small">{p.affected.join(", ") || "—"}</td><td className="small mono">{p.fixed.join(", ") || "—"}</td></tr>
              ))}</tbody>
            </table>
          ) : <div className="muted small">{live && !detail ? <span className="inline-loading"><Spinner size="sm" />Loading…</span> : "The advisory lists no fixed versions."}</div>}
        </section>

        {(fix || workaround) && (
          <section className="col" style={{ gap: 6 }}>
            {fix && <div><span className="strong"><Icon name="wrench" size={13} /> Fix: </span>{fix}</div>}
            {workaround && <div><span className="strong"><Icon name="shield" size={13} /> Workaround: </span>{workaround}</div>}
          </section>
        )}

        <section>
          <h3 style={H3}>In your estate {matches.length ? <span className="muted small">({matches.length} vulnerabilit{matches.length === 1 ? "y" : "ies"}, {row.assets.toLocaleString()} asset{row.assets === 1 ? "" : "s"})</span> : null}</h3>
          {matches.length ? (
            <table className="lv-table">
              <thead><tr><th>Vulnerability</th><th>LOB</th><th>Product</th><th>Matched by</th></tr></thead>
              <tbody>{matches.slice(0, 25).map((m) => (
                <tr key={m.id} className="clickable" onClick={() => nav(`/vulnerabilities/${m.id}`)}>
                  <td><span className="strong">{m.name}</span>{!m.open && <span className="muted small"> · resolved</span>}</td>
                  <td className="small">{m.lob}</td><td className="small">{m.product || "—"}</td><td><Tag>{m.how}</Tag></td>
                </tr>
              ))}</tbody>
            </table>
          ) : <div className="muted small">{live && !detail ? <span className="inline-loading"><Spinner size="sm" />Loading…</span> : "Nothing in the estate matches this advisory by CVE or vendor/product. A case can still watch its CVEs."}</div>}
          {matches.length > 25 && <div className="muted small" style={{ marginTop: 6 }}>Showing 25 of {matches.length}.</div>}
        </section>

        {!!detail?.cases.length && (
          <section>
            <h3 style={H3}>Cases</h3>
            <div className="row wrap" style={{ gap: 6 }}>{detail.cases.map((c) => <button key={c.id} className="btn sm" onClick={() => onCase(c.ref)}>{c.ref} · {c.title}</button>)}</div>
          </section>
        )}
        {row.url && <a className="link small" href={row.url} target="_blank" rel="noreferrer noopener"><Icon name="external" size={13} /> Open the vendor advisory</a>}
        {!!fixedAll.length && <div className="muted small">Upgrade target{fixedAll.length === 1 ? "" : "s"}: {fixedAll.join(", ")}</div>}
      </div>
      <NewCaseModal open={caseOpen} onClose={() => setCaseOpen(false)}
        vulnIds={live ? [] : matches.filter((m) => m.open).map((m) => m.id)}
        advisory={{ id: row.id, liveId: row.liveId, sourceId: row.sourceId, title: row.title, vendor: row.vendor, product: row.products[0]?.product, cves: row.cves, severity: row.severity }}
        onCreated={(c) => onCase(c.id)} />
      <TargetedScanModal open={scanOpen} onClose={() => setScanOpen(false)}
        target={scanOpen ? { label: row.sourceId, cves: row.cves, vulnIds: live ? [] : matches.filter((m) => m.open).map((m) => m.id), advisoryId: row.liveId, product: row.products[0]?.product, vendor: row.vendor, itemKey: row.cves[0] ? `cve:${row.cves[0]}` : `adv:${row.id}`,
          lobs: live ? [...new Set(matches.filter((m) => m.open).map((m) => m.lob))].filter((l) => l !== "—").map((l) => ({ lob: l, hosts: matches.filter((m) => m.open && m.lob === l).length, basis: "affected" as const })) : undefined } : null} />
    </Drawer>
  );
}
