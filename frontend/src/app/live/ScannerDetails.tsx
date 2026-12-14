/**
 * What the scanner's export says about one vulnerability, beyond the score: Tenable's VPR, Exploit?,
 * exploit frameworks, risk factor, STIG severity, CVSS vectors, references, plugin dates, end of life,
 * accepted risk, and each host's plugin output (cut in the list, whole on request).
 */
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { Card } from "../ui/kit";
import { Icon } from "../ui/icons";
import { fmtDate } from "../data/core";
import * as api from "./api";
import type { UniqueVulnerabilityDetail } from "../../api/client";

const OUTPUT_CUT = 600;

export function ScannerDetailsCard({ vulnId }: { vulnId: string }) {
  const [d, setD] = useState<UniqueVulnerabilityDetail | null>(null);
  const [error, setError] = useState(false);
  const [openOut, setOpenOut] = useState<Record<number, boolean>>({});
  const [allOut, setAllOut] = useState(false);
  useEffect(() => {
    let off = false;
    api.vulns.detail(vulnId).then((x) => { if (!off) setD(x); }).catch(() => { if (!off) setError(true); });
    return () => { off = true; };
  }, [vulnId]);
  if (error) return <Card title="Scanner details"><div className="muted small">The scanner details could not be read just now.</div></Card>;
  if (!d) return <Card title="Scanner details"><div className="muted small">Reading the scanner details…</div></Card>;
  const x = d.details;
  if (!x) return null;
  const date = (s?: string | null) => (s ? fmtDate(s) : undefined);
  const rows: [string, ReactNode][] = [
    ["Risk factor", x.risk_factor],
    ["STIG severity", x.stig_severity],
    ["VPR", x.vpr_score != null ? <span className="mono">{x.vpr_score.toFixed(1)}</span> : undefined],
    ["Exploit?", x.exploit_available == null ? undefined : x.exploit_available ? "Yes" : "No"],
    ["Exploit ease", x.exploit_ease],
    ["CVSS v3 vector", x.cvss_v3_vector ? <span className="mono small">{x.cvss_v3_vector}</span> : undefined],
    ["CVSS v3 temporal", x.cvss_v3_temporal_score != null ? <span className="mono">{x.cvss_v3_temporal_score}</span> : undefined],
    ["CVSS v2 vector", x.cvss_v2_vector ? <span className="mono small">{x.cvss_v2_vector}</span> : undefined],
    ["Plugin", [x.plugin_ids.join(", "), x.plugin_family, x.plugin_version ? `version ${x.plugin_version}` : ""].filter(Boolean).join(" · ") || undefined],
    ["Check type", x.check_type],
    ["Vulnerability published", date(x.vuln_publication_date)],
    ["Patch published", x.patch_publication_date ? `${date(x.patch_publication_date)}${x.patch_age_days != null ? ` (${x.patch_age_days} days ago)` : ""}` : undefined],
    ["Plugin published", date(x.plugin_publication_date)],
    ["Plugin modified", date(x.plugin_modification_date)],
    ["First discovered", date(x.first_discovered)],
    ["Last observed", date(x.last_observed)],
    ["Security end of life", x.security_eol_date ? <span className={x.end_of_life ? "strong" : undefined} style={x.end_of_life ? { color: "var(--high)" } : undefined}>{date(x.security_eol_date)}{x.end_of_life ? " (passed)" : ""}</span> : undefined],
    ["CPE", x.cpe?.length ? <span className="mono small" style={{ overflowWrap: "anywhere" }}>{x.cpe.join(", ")}</span> : undefined],
    ["BID", x.bid?.length ? x.bid.join(", ") : undefined],
    ["Cross references", x.cross_references?.length ? <span className="small" style={{ overflowWrap: "anywhere" }}>{x.cross_references.join(", ")}</span> : undefined],
    ["Repository", x.repositories?.length ? x.repositories.join(", ") : undefined],
    ["Ports", x.ports.length ? x.ports.join(", ") : undefined],
  ];
  const shown = rows.filter(([, v]) => v !== undefined && v !== null && v !== "");
  const accepted = [...(x.accept_risk_comments ?? []).map((c) => ["Accepted risk", c] as const), ...(x.recast_risk_comments ?? []).map((c) => ["Recast risk", c] as const)];
  const outputs = (d.occurrences ?? []).filter((o) => o.plugin_output);
  const outShown = allOut ? outputs : outputs.slice(0, 5);
  return (
    <Card title={<span className="row" style={{ gap: 8 }}><Icon name="binoculars" size={16} />Scanner details</span>} sub="From the scan export">
      {((x.exploit_frameworks ?? []).length > 0 || x.end_of_life) && (
        <div className="row wrap" style={{ gap: 6, marginBottom: 10 }}>
          {(x.exploit_frameworks ?? []).map((f) => <span key={f} className="badge tone-crit" title="An exploit framework with a module for this vulnerability">{f}</span>)}
          {x.end_of_life && <span className="badge tone-high">End of life</span>}
        </div>
      )}
      {accepted.length > 0 && (
        <div className="imp-error" style={{ marginBottom: 10, background: "var(--med-soft)" }}>
          <Icon name="info" size={16} className="ico" />
          <div><b>Risk accepted or recast in the scanner</b><span className="why">It stays listed and scored here. {accepted.slice(0, 3).map(([k, c]) => `${k}: ${c}`).join(" · ")}</span></div>
        </div>
      )}
      <dl className="kv">
        {shown.map(([k, v]) => (<Fragment key={k}><dt className="small">{k}</dt><dd>{v}</dd></Fragment>))}
      </dl>
      {outputs.length > 0 && (
        <div className="col" style={{ gap: 6, marginTop: 12 }}>
          <div className="section-label">Plugin output ({outputs.length} host{outputs.length === 1 ? "" : "s"})</div>
          {outShown.map((o, i) => {
            const text = o.plugin_output ?? "";
            const long = text.length > OUTPUT_CUT;
            const open = !!openOut[i];
            return (
              <div key={`${o.host_id}-${i}`} className="col" style={{ gap: 4 }}>
                <span className="small strong">{o.host}{o.port && o.port !== "0" ? `:${o.port}` : ""}</span>
                <pre className="mono xs" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", margin: 0, padding: 8, background: "var(--surface-2)", borderRadius: 8, maxHeight: open ? undefined : 180, overflow: "auto" }}>{open || !long ? text : `${text.slice(0, OUTPUT_CUT)}…`}</pre>
                {long && <button className="link small" style={{ alignSelf: "flex-start" }} onClick={() => setOpenOut({ ...openOut, [i]: !open })}>{open ? "Show less" : "Show the whole output"}</button>}
              </div>
            );
          })}
          {outputs.length > 5 && <button className="link small" style={{ alignSelf: "flex-start" }} onClick={() => setAllOut(!allOut)}>{allOut ? "Show fewer hosts" : `Show all ${outputs.length} hosts`}</button>}
        </div>
      )}
    </Card>
  );
}
