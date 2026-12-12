/** Telco knowledge (/inventory/knowledge): reference catalog of 3GPP / telco node types, with what is in the inventory. */
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { critLabel, nodeTypeKey } from "../../data/governance";
import { DOMAINS, NF_CATALOG, PLANE_LABEL, inventoryNodesSlice, nfOf, stateOf, type NfType } from "../../data/inventory";
import { Icon } from "../../ui/icons";
import { Badge, Card, EmptyState, PageHeader, SearchInput, cx } from "../../ui/kit";
import { PlaneTag, useInvCtx } from "./common";

const PROTO_NOTES: { proto: string; port: string; note: string }[] = [
  { proto: "Diameter", port: "TCP/SCTP 3868", note: "AAA signalling between EPC/IMS nodes (S6a, Gx, Gy, Rx, Cx). Roaming Diameter crosses the IPX through DEA/DRA edge agents." },
  { proto: "GTP-C v2", port: "UDP 2123", note: "Session control between MME, SGW and PGW (S11, S5/S8). Roaming GTP-C is a common fraud and DoS path; filter at a GTP firewall." },
  { proto: "GTP-U", port: "UDP 2152", note: "Tunnels subscriber traffic (S1-U, N3, N9). Not encrypted by default; never expose to the internet." },
  { proto: "SCTP / SIGTRAN", port: "SCTP 2905 (M3UA), 36412 (S1AP), 38412 (NGAP)", note: "Carries SS7 over IP and RAN control protocols. Many vulnerability scanners cannot probe SCTP, so the OAM address is scanned instead." },
  { proto: "SS7 (MAP/CAP/ISUP)", port: "TDM or M3UA", note: "Legacy interconnect signalling. Location tracking, SMS interception and fraud are well documented; STPs need a signalling firewall." },
  { proto: "SIP", port: "UDP/TCP 5060, TLS 5061", note: "IMS and VoLTE call control. SBCs sit at every border; toll fraud and registration floods are the usual attacks." },
  { proto: "PFCP", port: "UDP 8805", note: "SMF control of UPFs (N4). No built-in authentication: keep it on an isolated network." },
  { proto: "HTTP/2 SBI", port: "TCP 443/8443 (TLS)", note: "5G service-based interfaces between NFs, registered in the NRF and authorised with OAuth2 tokens. Roaming SBI goes through a SEPP." },
  { proto: "SNMP", port: "UDP 161/162", note: "Element management and alarms. v1/v2c community strings are plain text; require v3 with authPriv." },
  { proto: "NETCONF / SSH", port: "TCP 830 / 22", note: "Configuration of routers and cloud-native NFs. Usually the address the VA scanner authenticates against." },
];

const STANDARDS: { name: string; body: string; text: string }[] = [
  { name: "GSMA FS.11", body: "GSMA", text: "SS7 interconnect security: categorises MAP/CAP messages by risk and describes how a signalling firewall screens them at the STP." },
  { name: "GSMA FS.19", body: "GSMA", text: "Diameter interconnect security: which Diameter messages from roaming partners to filter and how the edge agent should check origin realm and host." },
  { name: "GSMA FS.20", body: "GSMA", text: "GTP security: filtering GTP-C and GTP-U at the roaming border, checking TEIDs, sequence numbers and the plausibility of location." },
  { name: "GSMA FS.36", body: "GSMA", text: "5G interconnect security: SEPP deployment, N32 protection (TLS or PRINS) and screening of roaming SBI messages." },
  { name: "3GPP SCAS", body: "3GPP TS 33.1xx", text: "Security Assurance Specifications per network function (for example TS 33.117 general, 33.512 AMF, 33.513 UPF): the test cases a vendor runs before release." },
  { name: "GSMA NESAS", body: "GSMA / 3GPP", text: "Network Equipment Security Assurance Scheme: audits the vendor's development and product lifecycle, then evaluates products against SCAS in an accredited lab." },
];

export function KnowledgePage() {
  const nodes = inventoryNodesSlice.use();
  const ctx = useInvCtx();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const sel = nfOf(params.get("type") ?? "") ?? null;
  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const n of nodes) { const k = nfOf(n.nodeType)?.key ?? n.nodeType; m.set(k, (m.get(k) ?? 0) + 1); }
    return m;
  }, [nodes]);
  const unknown = useMemo(() => [...new Set(nodes.filter((n) => !nfOf(n.nodeType)).map((n) => n.nodeType))], [nodes]);
  const ql = q.trim().toLowerCase();
  const list = NF_CATALOG.filter((t) => !ql || `${t.key} ${t.full} ${t.domain} ${t.what} ${t.interfaces.map((i) => `${i.name} ${i.proto} ${i.port}`).join(" ")}`.toLowerCase().includes(ql));
  const pick = (t: NfType | null) => setParams(t ? { type: t.key } : {}, { replace: true });

  return (
    <div className="page iv-page">
      <PageHeader title="Telco knowledge" crumbs={[{ label: "Network inventory", to: "/inventory" }]} />
      <div className="iv-kgrid">
        <Card pad={false}>
          <div style={{ padding: 10, borderBottom: "1px solid var(--line)" }}><SearchInput value={q} onChange={setQ} placeholder="Type, protocol or port…" /></div>
          <div className="iv-klist">
            <button className={cx("iv-kitem", !sel && "on")} onClick={() => pick(null)}><Icon name="layers" size={15} /><span className="strong">Overview</span></button>
            {DOMAINS.map((d) => {
              const items = list.filter((t) => t.domain === d);
              if (!items.length) return null;
              return (
                <div key={d}>
                  <div className="iv-kdomain">{d}</div>
                  {items.map((t) => (
                    <button key={t.key} className={cx("iv-kitem", sel?.key === t.key && "on")} onClick={() => pick(t)} title={t.full}>
                      <span className="strong" style={{ minWidth: 0 }}>{t.key}</span>
                      <span className="muted xs ellipsis" style={{ minWidth: 0 }}>{t.full}</span>
                      <span className="c">{counts.get(t.key) ?? 0}</span>
                    </button>
                  ))}
                </div>
              );
            })}
            {!list.length && <div className="muted small" style={{ padding: 12 }}>No match</div>}
          </div>
        </Card>
        {sel ? <Detail t={sel} count={counts.get(sel.key) ?? 0} ctx={ctx} nodes={nodes} /> : <Overview counts={counts} unknown={unknown} onPick={pick} />}
      </div>
    </div>
  );
}

function Overview({ counts, unknown, onPick }: { counts: Map<string, number>; unknown: string[]; onPick: (t: NfType) => void }) {
  return (
    <div className="col" style={{ gap: 16, minWidth: 0 }}>
      <Card title="How to use this catalog" sub="Reference for inventory owners, VA analysts and OEM integrators">
        <div className="col small" style={{ gap: 8, color: "var(--ink-2)" }}>
          <p style={{ margin: 0 }}>Each node type lists what it does, the interfaces and ports it normally exposes, a default criticality with the reason, the exposures attackers use and what to check before go-live. Hover a node type anywhere in Network inventory to see a short version.</p>
          <p style={{ margin: 0 }}>Criticality shown on nodes comes from the <Link className="link" to="/configure/node-types">node type registry</Link> when the type is classified there; the catalog default here is only a starting point.</p>
          <p style={{ margin: 0 }}>Most telco nodes have several addresses. Signalling and user-plane addresses (SCTP, GTP, Diameter) rarely answer a VA scanner; the OAM or a NAT'd management address is the one to scan, which is why each interface carries its own scan IP.</p>
        </div>
      </Card>
      <Card title="Node types by domain" sub="Count in this inventory">
        <div className="grid g2" style={{ gap: 12 }}>
          {DOMAINS.map((d) => {
            const items = NF_CATALOG.filter((t) => t.domain === d);
            const total = items.reduce((s, t) => s + (counts.get(t.key) ?? 0), 0);
            return (
              <div key={d} className="iv-panel">
                <div className="row" style={{ marginBottom: 6 }}><span className="strong">{d}</span><span className="spacer" /><span className="muted small">{total} node{total === 1 ? "" : "s"}</span></div>
                <div className="row wrap" style={{ gap: 4 }}>
                  {items.map((t) => <button key={t.key} className="tag" style={{ cursor: "pointer" }} title={t.full} onClick={() => onPick(t)}>{t.key} <span className="faint">{counts.get(t.key) ?? 0}</span></button>)}
                </div>
              </div>
            );
          })}
        </div>
        {unknown.length > 0 && <div className="small" style={{ marginTop: 12 }}><Badge tone="high">Not in catalog</Badge> <span className="muted">{unknown.join(", ")}: classify in </span><Link className="link" to="/configure/node-types">Node types</Link></div>}
      </Card>
      <div className="grid g2">
        <Card title="Protocols and ports" sub="What runs on telco interfaces">
          <div style={{ overflowX: "auto" }}>
            <table className="tbl iv-ports" style={{ minWidth: 0 }}>
              <thead><tr><th>Protocol</th><th>Port</th></tr></thead>
              <tbody>{PROTO_NOTES.map((p) => <tr key={p.proto} title={p.note}><td style={{ whiteSpace: "nowrap" }}>{p.proto}</td><td><div>{p.port}</div><div className="muted xs" style={{ fontFamily: "var(--font)", whiteSpace: "normal" }}>{p.note}</div></td></tr>)}</tbody>
            </table>
          </div>
        </Card>
        <Card title="Standards and assurance" sub="Summaries in our own words">
          <div className="col" style={{ gap: 10 }}>
            {STANDARDS.map((s) => <div key={s.name}><div className="row" style={{ gap: 6 }}><span className="strong">{s.name}</span><span className="muted xs">{s.body}</span></div><div className="small" style={{ color: "var(--ink-2)" }}>{s.text}</div></div>)}
          </div>
        </Card>
      </div>
    </div>
  );
}

function Detail({ t, count, ctx, nodes }: { t: NfType; count: number; ctx: ReturnType<typeof useInvCtx>; nodes: ReturnType<typeof inventoryNodesSlice.use> }) {
  const reg = ctx.types.find((x) => nodeTypeKey(x.name) === nodeTypeKey(t.registryName ?? t.key));
  const mine = nodes.filter((n) => nfOf(n.nodeType)?.key === t.key);
  const byState = new Map<string, number>(); for (const n of mine) byState.set(n.state, (byState.get(n.state) ?? 0) + 1);
  const vendors = [...new Set(mine.map((n) => n.vendor))];
  const tone = t.defaultCrit >= 5 ? "crit" : t.defaultCrit === 4 ? "high" : t.defaultCrit === 3 ? "med" : "neutral";
  return (
    <div className="col" style={{ gap: 16, minWidth: 0 }}>
      <Card pad>
        <div className="col" style={{ gap: 10 }}>
          <div className="row wrap" style={{ gap: 10 }}>
            <span style={{ fontSize: 22, fontWeight: 650 }}>{t.key}</span>
            <span className="muted">{t.full}</span>
            <Badge tone="neutral">{t.domain}</Badge>
            <span className="spacer" />
            <Link className="btn sm" to={`/inventory/nodes?type=${encodeURIComponent(t.key)}`}><Icon name="server" size={14} />{count} in inventory</Link>
          </div>
          <div style={{ color: "var(--ink-2)" }}>{t.what}</div>
          {count > 0 && <div className="row wrap small muted" style={{ gap: 10 }}>{[...byState].map(([s, c]) => <span key={s}>{stateOf(s as never).label}: <b style={{ color: "var(--ink)" }}>{c}</b></span>)}<span>· OEMs: {vendors.join(", ")}</span></div>}
        </div>
      </Card>
      <div className="grid g2">
        <Card title="Criticality">
          <div className="col" style={{ gap: 8 }}>
            <div className="row" style={{ gap: 8 }}><span className={cx("badge", `tone-${tone}`)}>{t.defaultCrit} · {critLabel(t.defaultCrit)}</span><span className="muted small">catalog default</span></div>
            <div className="small" style={{ color: "var(--ink-2)" }}>{t.critWhy}</div>
            <div className="small">{reg
              ? <>Registry: <b>{reg.name}</b> is classified at <b>{reg.criticality} · {critLabel(reg.criticality)}</b>, which nodes of this type use.</>
              : <span className="iv-warnc">Not classified in the node type registry: nodes use the LOB default.</span>} <Link className="link" to="/configure/node-types">Node types</Link></div>
            <div className="small muted">Host EDR: {t.edrSupported ? "supported (Linux/Windows guest or server), required by the go-live gate" : "not supported on this platform; the gate marks it not applicable"}.</div>
          </div>
        </Card>
        <Card title="Typical IP interfaces" sub="What an OEM delivery should list">
          <div className="col" style={{ gap: 6 }}>
            {t.template.map(([p, l], i) => <div key={i} className="row" style={{ gap: 8 }}><PlaneTag plane={p} /><span className="small">{l}</span><span className="spacer" /><span className="muted xs">{PLANE_LABEL[p]}</span></div>)}
            <div className="muted xs" style={{ marginTop: 4 }}>Scan the OAM (or NAT'd management) address; signalling and user-plane addresses are listed for conflict checks.</div>
          </div>
        </Card>
      </div>
      <Card title="Interfaces, protocols and ports">
        <div style={{ overflowX: "auto" }}>
          <table className="tbl iv-ports">
            <thead><tr><th>Interface</th><th>Protocol</th><th>Port</th></tr></thead>
            <tbody>{t.interfaces.map((i) => <tr key={i.name}><td>{i.name}</td><td style={{ fontFamily: "var(--font)" }}>{i.proto}</td><td>{i.port}</td></tr>)}</tbody>
          </table>
        </div>
      </Card>
      <div className="grid g2">
        <Card title="Typical exposures"><ul className="iv-ul small">{t.exposures.map((e, i) => <li key={i}>{e}</li>)}</ul></Card>
        <Card title="Security guidance"><ul className="iv-ul small">{t.guidance.map((e, i) => <li key={i}>{e}</li>)}</ul>
          {t.refs.length > 0 && <div className="row wrap" style={{ gap: 4, marginTop: 10 }}>{t.refs.map((r) => <span key={r} className="tag xs">{r}</span>)}</div>}
        </Card>
      </div>
      {mine.length === 0 && <EmptyState icon="server" title={`No ${t.key} nodes in the inventory`} body="Upload an OEM delivery or add a node to start tracking this type." action={<Link className="btn sm" to="/inventory/uploads">Upload inventory</Link>} />}
    </div>
  );
}
