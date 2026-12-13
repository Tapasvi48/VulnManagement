import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, Tabs, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { settingsSlice, dnsSlice, ipNum, parseScope } from "../../data/easm";
import { EaFrame } from "./frame";
import { useColl, useEaMode } from "./store";
import { fmtN } from "./common";
import { saveSettings } from "./actions";
import { SeedsTab } from "./seeds";
import { AttributionTab, AsnTab, DnsTab } from "./intel";

type Tab = "seeds" | "review" | "exclusions" | "asn" | "dns";

export function DiscoveryPage() {
  const [sp, setSp] = useSearchParams();
  const tab = ((["seeds", "review", "exclusions", "asn", "dns"] as Tab[]).find((t) => t === sp.get("tab")) ?? "seeds") as Tab;
  const mode = useEaMode();
  const targets = useColl("targets").rows;
  const cands = useColl("candidates").rows;
  const dns = dnsSlice.use();
  const excl = String(settingsSlice.use().scan_exclusions ?? "");
  const pending = cands.filter((c) => c.status === "pending").length;
  return (
    <EaFrame wide>
      <PageHeader title="Discovery & scope" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Discovery" }]} />
      <Tabs value={tab} onChange={(t) => setSp(t === "seeds" ? {} : { tab: t })} tabs={[
        { value: "seeds", label: "Seeds", count: targets.length },
        { value: "review", label: "Attribution review", count: pending },
        { value: "exclusions", label: "Exclusions", count: excl.split(/[,\n]/).filter((x) => x.trim()).length },
        { value: "asn", label: "ASN lookup" },
        { value: "dns", label: "DNS & mail", count: mode === "remote" ? undefined : dns.length },
      ]} />
      {tab === "seeds" && <SeedsTab />}
      {tab === "review" && <AttributionTab />}
      {tab === "exclusions" && <Exclusions />}
      {tab === "asn" && <AsnTab />}
      {tab === "dns" && (mode === "remote" && !dns.length
        ? <div className="card"><div className="ea-empty-sm">The EASM server keeps DNS records per sub-domain. Open a sub-domain in Assets to see its records.</div></div>
        : <DnsTab />)}
    </EaFrame>
  );
}

/** Ranges of the form a.b.c.d, a.b.c.d/nn or a.b.c.d-e.f.g.h → [lo, hi]. Names are matched literally. */
function rangeOf(v: string): [number, number] | null {
  const s = v.trim();
  const cidr = s.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (cidr) { const n = ipNum(cidr[1]); const size = 2 ** (32 - Number(cidr[2])); const lo = n - (n % size); return [lo, lo + size - 1]; }
  const rng = s.match(/^(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)$/);
  if (rng) return [ipNum(rng[1]), ipNum(rng[2])];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) { const n = ipNum(s); return [n, n]; }
  return null;
}

function Exclusions() {
  const toast = useToast();
  const saved = String(settingsSlice.use().scan_exclusions ?? "");
  const hosts = useColl("hosts").rows;
  const targets = useColl("targets").rows;
  const [text, setText] = useState(saved.split(/\s*,\s*/).filter(Boolean).join("\n"));
  const [busy, setBusy] = useState(false);
  const lines = text.split(/\n|,/).map((x) => x.trim()).filter(Boolean);
  const parsed = useMemo(() => lines.map((l) => {
    const r = rangeOf(l);
    const p = parseScope(l);
    const err = r ? "" : p.error ?? "";
    const ext = hosts.filter((h) => h.surface === "external");
    const hits = r ? ext.filter((h) => { const n = ipNum(h.ip); return n >= r[0] && n <= r[1]; }) : ext.filter((h) => h.hostname === l || h.hostname.endsWith("." + l));
    const seeds = targets.filter((t) => { if (!r) return t.value === l; const tr = rangeOf(t.value); return !!tr && tr[0] <= r[1] && r[0] <= tr[1]; });
    return { l, err, size: r ? r[1] - r[0] + 1 : 1, hits, seeds };
  }), [text, hosts, targets]); // eslint-disable-line react-hooks/exhaustive-deps
  const bad = parsed.filter((p) => p.err);
  const dirty = lines.join(", ") !== saved.split(/\s*,\s*/).filter(Boolean).join(", ");
  const save = async () => {
    if (bad.length) return toast(`Fix ${bad.length} line(s) first`, "alert");
    setBusy(true); const r = await saveSettings({ scan_exclusions: lines.join(", ") }); setBusy(false);
    toast(r.ok ? `${lines.length} exclusion(s) saved — they never receive packets` : r.message, r.ok ? "check" : "alert");
  };
  return (
    <div className="ea-grid-2-1">
      <div className="card"><div className="card-head"><h3>Never scan</h3><span className="spacer" />{dirty && <span className="ea-pill demo">Unsaved</span>}</div>
        <div className="card-body col" style={{ gap: 10 }}>
          <textarea className="textarea mono" rows={10} value={text} onChange={(e) => setText(e.target.value)} placeholder={"198.51.100.254\n203.0.113.0/28\nlegal-hold.example.net"} aria-label="Exclusions, one per line" />
          <div className="row"><button className="btn primary" disabled={busy || !dirty} onClick={() => void save()}><Icon name="check" size={14} />{busy ? "Saving…" : "Save exclusions"}</button>
            <button className="btn" disabled={!dirty} onClick={() => setText(saved.split(/\s*,\s*/).filter(Boolean).join("\n"))}>Discard changes</button>
            <span className="small muted">One IP, CIDR, range or host name per line.</span></div>
          <div className="ea-tbl-scroll"><table className="tbl"><thead><tr><th>Entry</th><th>Addresses</th><th>Inside seeds</th><th>Known hosts it hides</th></tr></thead><tbody>
            {parsed.map((p) => (
              <tr key={p.l}><td className="mono">{p.l}{p.err && <div className="xs" style={{ color: "var(--crit)" }}>{p.err}</div>}</td>
                <td className="mono small">{p.err ? "—" : fmtN(p.size)}</td>
                <td className="small">{p.seeds.length ? p.seeds.map((t) => t.label).join(", ") : <span className="faint">none</span>}</td>
                <td className="small">{p.hits.length ? <span className="ea-pill demo" title={p.hits.map((h) => h.ip).join(", ")}>{p.hits.length} host(s)</span> : <span className="faint">none</span>}</td></tr>
            ))}
            {!parsed.length && <tr><td colSpan={4} className="small muted">No exclusions. Every address inside an allowed seed may be scanned.</td></tr>}
          </tbody></table></div>
        </div></div>
      <div className="card"><div className="card-head"><h3>How exclusions work</h3></div><div className="card-body small col" style={{ gap: 8, color: "var(--ink-2)" }}>
        <div>Exclusions win over every seed: the scanner drops these addresses before any phase, including passive look-ups that would touch them.</div>
        <div>Use them for shared hosting, a partner's interconnect, lawful-intercept gear or anything under legal hold. To stop scanning a whole seed, block the seed instead — it keeps the record and the reason.</div>
        <div>Hosts already in the inventory that an exclusion covers stay visible but are not re-scanned; they age out when their last-seen date passes the retention window.</div>
      </div></div>
    </div>
  );
}
