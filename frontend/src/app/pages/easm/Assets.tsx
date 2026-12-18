/**
 * Asset inventory: one page for every asset type with type tabs, a search language, facet filters, saved views
 * (pre-made views are locked), column choice, bulk actions and the entity drawer.
 */
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader, DataTable, FilterChip, SearchInput, Modal, Field, useToast, Popover, type Column } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { assetsSlice, personName, currentUser } from "../../data/core";
import { uid } from "../../data/store";
import {
  viewsSlice, linkAssets, telcoClassify, daysLeft, isOpen, lobName, SEV_RANK,
  type AssetType, type SavedView, type TestingStatus,
} from "../../data/easm";
import { EaFrame } from "./frame";
import { MixCell } from "./drawers";
import {
  openEntity, Cell, LobTag, RiskMeter, GradeBadge, TelcoTag, TestingPill, Brand, vendorOf, agoShort, dateShort, fmtN, CopyMenu, EaMenu, ChipX, Shot,
  ASSET_LABEL, ASSET_ICON, TESTING_LABEL, cap,
} from "./common";
import { useEa, type Ea } from "./store";
import { overlaySlice, testingOf, setTesting, setHostWatch, startScan, createTickets, type Overlay } from "./actions";

const TYPES: AssetType[] = ["domain", "subdomain", "ip", "netblock", "asn", "cloud", "webapp", "service", "technology", "certificate"];
/* eslint-disable @typescript-eslint/no-explicit-any */
type Row = any;
interface Facet { key: string; label: string; get: (r: Row) => string | string[] | undefined; labelOf?: (v: string) => string }
interface Cfg { rows: Row[]; key: (r: Row) => string; text: (r: Row) => string; fields: (r: Row) => Record<string, string | number | undefined>; facets: Facet[]; columns: Column<Row>[]; csv: (r: Row) => Record<string, unknown>; hostIds?: (r: Row) => string[]; testingId?: (r: Row) => string | undefined }
const yn = (b: boolean) => (b ? "yes" : "no");
const riskBand = (v: number) => (v >= 80 ? "80–100" : v >= 60 ? "60–79" : v >= 40 ? "40–59" : "0–39");
const LOB_LABEL = (v: string) => lobName(v);

function cfgFor(type: AssetType, ea: Ea, ov: Overlay, assets: ReturnType<typeof assetsSlice.get>): Cfg {
  const openF = (hid: string) => ea.findings.filter((f) => f.hostId === hid && isOpen(f));
  const tOf = (id: string) => ea.targetById.get(id);
  switch (type) {
    case "ip": {
      const rows = ea.hosts.map((h) => ({ ...h, _lob: ea.lobOf(h), _owner: ea.ownerOf(h), _f: openF(h.id), _ports: ea.ports.filter((p) => p.hostId === h.id), _link: linkAssets(h, ea.lobOf(h), assets).state, _testing: testingOf(ov, h.id, h.testing) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.ip} ${r.hostname} ${r.org} ${r.asn} ${r.netname} ${r.tags.join(" ")}`,
        fields: (r) => ({ ip: r.ip, risk: r.risk, port: r._ports.map((p: Row) => p.port).join(","), lob: r._lob, seed: tOf(r.targetId)?.label, country: r.country, asn: r.asn, os: r.os, tag: r.tags.join(",") }),
        facets: [
          { key: "surface", label: "Surface", get: (r) => r.surface }, { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }, { key: "seed", label: "Seed", get: (r) => tOf(r.targetId)?.label },
          { key: "risk", label: "Risk", get: (r) => riskBand(r.risk) }, { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v },
          { key: "attribution", label: "Attribution", get: (r) => r.attribution }, { key: "link", label: "Console asset", get: (r) => r._link }, { key: "watch", label: "Watchlist", get: (r) => yn(r.watched) },
          { key: "country", label: "Country", get: (r) => r.country }, { key: "tag", label: "Tag", get: (r) => r.tags },
        ],
        columns: [
          { key: "ip", header: "IP address", render: (r) => <span className="row" style={{ gap: 6 }}>{r.watched && <Icon name="star" size={12} />}<Cell mono sub={r.hostname || "no PTR"}>{r.ip}</Cell></span>, sort: (r) => r.ip.split(".").map((x: string) => x.padStart(3, "0")).join(".") },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk, width: 110 },
          { key: "exp", header: "Open exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.reduce((s: number, f: Row) => s + SEV_RANK[f.severity as keyof typeof SEV_RANK] ** 2, 0), width: 120 },
          { key: "ports", header: "Services", render: (r) => <span className="mono small ellipsis" title={r._ports.map((p: Row) => `${p.port}/${p.proto} ${p.product}`).join("\n")}>{r._ports.slice(0, 6).map((p: Row) => p.port).join(", ")}{r._ports.length > 6 ? ` +${r._ports.length - 6}` : ""}</span>, sort: (r) => r._ports.length },
          { key: "net", header: "Network", render: (r) => <Cell sub={r.netname}>{r.asn === "—" ? "Private" : `${r.asn} · ${r.asnHolder}`}</Cell>, sort: (r) => r.asn },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "link", header: "Console asset", render: (r) => <span className={`ea-pill ${r._link === "linked" ? "live" : r._link === "ambiguous" ? "bad" : ""}`}>{cap(r._link)}</span>, sort: (r) => r._link, hidden: false },
          { key: "owner", header: "Owner", render: (r) => <span className="small ellipsis">{r._owner ? personName(r._owner) : "—"}</span>, sort: (r) => r._owner ?? "" },
          { key: "seen", header: "Last seen", render: (r) => <span className="small muted">{agoShort(r.lastSeen)}</span>, sort: (r) => r.lastSeen },
        ],
        csv: (r) => ({ ip: r.ip, hostname: r.hostname, surface: r.surface, risk: r.risk, lob: lobName(r._lob), owner: r._owner ?? "", asn: r.asn, org: r.org, country: r.country, ports: r._ports.map((p: Row) => `${p.port}/${p.proto}`).join(" "), open_exposures: r._f.length, testing: r._testing, console_asset: r._link, last_seen: r.lastSeen }),
        hostIds: (r) => [r.id], testingId: (r) => r.id };
    }
    case "service": {
      const rows = ea.ports.filter((p) => p.state === "open").map((p) => { const h = ea.hostById.get(p.hostId); return { ...p, _h: h, _lob: ea.lobOf(h), _telco: telcoClassify(p.port, p.proto, p.service, p.product, p.title), _f: ea.findings.filter((f) => f.hostId === p.hostId && f.port === p.port && isOpen(f)) }; });
      return { rows, key: (r) => r.id, text: (r) => `${r.ip} ${r.port} ${r.service} ${r.product} ${r.version} ${r._h?.hostname ?? ""}`,
        fields: (r) => ({ ip: r.ip, port: r.port, proto: r.proto, risk: r.risk, tech: r.product, service: r.service, lob: r._lob }),
        facets: [{ key: "proto", label: "Protocol", get: (r) => r.proto }, { key: "service", label: "Service", get: (r) => r.service }, { key: "telco", label: "Telecom plane", get: (r) => (r._telco ? "yes" : "no") }, { key: "risky", label: "Risky (70+)", get: (r) => (r.risk >= 70 ? "1" : "0"), labelOf: (v) => (v === "1" ? "Risky" : "Not risky") },
          { key: "new", label: "Since baseline", get: (r) => (r.baselined ? "baselined" : "new") }, { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }, { key: "surface", label: "Surface", get: (r) => r._h?.surface }],
        columns: [
          { key: "ep", header: "Endpoint", render: (r) => <Cell mono sub={r._h?.hostname}>{r.ip}:{r.port}/{r.proto}</Cell>, sort: (r) => r.port },
          { key: "svc", header: "Service", render: (r) => <span className="row" style={{ gap: 6 }}><Brand name={vendorOf(r.product, r.title)}>{r.product || r.service}</Brand><span className="muted small">{r.version}</span></span>, sort: (r) => r.product },
          { key: "plane", header: "Plane", render: (r) => <TelcoTag port={r.port} proto={r.proto} service={r.service} product={r.product} title={r.title} />, sort: (r) => (r._telco ? 1 : 0) },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk, width: 110 },
          { key: "exp", header: "Exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.length },
          { key: "new", header: "Baseline", render: (r) => (r.baselined ? <span className="muted small">Known</span> : <span className="ea-pill info">New</span>), sort: (r) => (r.baselined ? 0 : 1) },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
          { key: "seen", header: "First seen", render: (r) => <span className="small muted">{dateShort(r.firstSeen)}</span>, sort: (r) => r.firstSeen },
        ],
        csv: (r) => ({ ip: r.ip, port: r.port, proto: r.proto, service: r.service, product: r.product, version: r.version, risk: r.risk, telecom: r._telco?.short ?? "", baselined: r.baselined, first_seen: r.firstSeen }), hostIds: (r) => [r.hostId] };
    }
    case "webapp": {
      const rows = ea.web.map((w) => { const h = ea.hostById.get(w.hostId); return { ...w, _h: h, _lob: ea.lobOf(h), _f: ea.findings.filter((f) => f.hostId === w.hostId && f.port === w.port && isOpen(f)) }; });
      return { rows, key: (r) => r.id, text: (r) => `${r.url} ${r.title} ${r.server} ${r.tech.join(" ")}`, fields: (r) => ({ ip: r.ip, port: r.port, status: r.status, tech: r.tech.join(","), grade: r.tlsGrade, lob: r._lob }),
        facets: [{ key: "status", label: "HTTP status", get: (r) => String(r.status) }, { key: "login", label: "Login page", get: (r) => yn(!!r.login) }, { key: "grade", label: "TLS grade", get: (r) => r.tlsGrade ?? "none" }, { key: "cdn", label: "CDN / WAF", get: (r) => r.cdn ?? r.waf ?? "none" },
          { key: "hsts", label: "HSTS", get: (r) => (r.missingHeaders.includes("Strict-Transport-Security") ? "missing" : "present") }, { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "url", header: "Application", render: (r) => <Cell sub={r.title}><span className="mono small">{r.url}</span></Cell>, sort: (r) => r.url },
          { key: "st", header: "Status", render: (r) => <span className={`mono small ${r.status >= 400 ? "muted" : ""}`}>{r.status}</span>, sort: (r) => r.status, width: 70 },
          { key: "srv", header: "Server", render: (r) => <Brand name={vendorOf(r.server)}>{r.server || "—"}</Brand>, sort: (r) => r.server },
          { key: "tech", header: "Technologies", render: (r) => <span className="ea-techs">{r.tech.slice(0, 4).map((t: string) => <Brand key={t} name={vendorOf(t)} size={13}>{t}</Brand>)}</span> },
          { key: "grade", header: "TLS", render: (r) => <GradeBadge g={r.tlsGrade} />, sort: (r) => r.tlsGrade ?? "Z", width: 60 },
          { key: "hdr", header: "Missing headers", render: (r) => <span className="mono small" title={r.missingHeaders.join("\n")}>{r.missingHeaders.length || "—"}</span>, sort: (r) => r.missingHeaders.length },
          { key: "exp", header: "Exposures", render: (r) => <MixCell list={r._f} />, sort: (r) => r._f.length },
          { key: "login", header: "Login", render: (r) => (r.login ? <span className="ea-pill demo">Login</span> : null), sort: (r) => (r.login ? 1 : 0) },
        ],
        csv: (r) => ({ url: r.url, status: r.status, title: r.title, server: r.server, tech: r.tech.join(" "), tls_grade: r.tlsGrade ?? "", missing_headers: r.missingHeaders.join(" "), cdn: r.cdn ?? "", waf: r.waf ?? "" }), hostIds: (r) => [r.hostId] };
    }
    case "certificate": {
      const rows = ea.certs.map((c) => ({ ...c, _d: daysLeft(c.notAfter), _lob: ea.lobOf(ea.hostById.get(c.hostId)) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.cn} ${r.sans.join(" ")} ${r.issuer} ${r.ip}`, fields: (r) => ({ ip: r.ip, port: r.port, days: r._d, grade: r.grade, issuer: r.issuer }),
        facets: [{ key: "expiry", label: "Expiry", get: (r) => (r._d < 0 ? "expired" : r._d <= 30 ? "30" : r._d <= 90 ? "90" : "later"), labelOf: (v) => (v === "expired" ? "Expired" : v === "30" ? "≤ 30 days" : v === "90" ? "31–90 days" : "Later") },
          { key: "grade", label: "Grade", get: (r) => r.grade }, { key: "issuer", label: "Issuer", get: (r) => r.issuer }, { key: "self", label: "Self-signed", get: (r) => yn(r.selfSigned) }, { key: "lob", label: "LOB", get: (r) => r._lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "cn", header: "Common name", render: (r) => <Cell sub={`${r.sans.length} SAN${r.sans.length === 1 ? "" : "s"} · ${r.ip}:${r.port}`}>{r.cn}</Cell>, sort: (r) => r.cn },
          { key: "exp", header: "Expires", render: (r) => <span className="small" style={{ color: r._d < 0 ? "var(--crit)" : r._d <= 30 ? "var(--high)" : undefined }}>{dateShort(r.notAfter)} · {r._d < 0 ? `expired ${-r._d}d` : `${r._d}d`}</span>, sort: (r) => r._d },
          { key: "grade", header: "Grade", render: (r) => <GradeBadge g={r.grade} />, sort: (r) => r.grade, width: 60 },
          { key: "iss", header: "Issuer", render: (r) => <Cell>{r.issuer}</Cell>, sort: (r) => r.issuer },
          { key: "proto", header: "Protocols", render: (r) => <span className="small mono">{r.protocols.join(" ")}</span> },
          { key: "key", header: "Key", render: (r) => <span className="small">{r.keyAlg}</span>, sort: (r) => r.keyAlg },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r._lob} />, sort: (r) => lobName(r._lob) },
        ],
        csv: (r) => ({ cn: r.cn, sans: r.sans.join(" "), issuer: r.issuer, not_after: r.notAfter, days_left: r._d, grade: r.grade, protocols: r.protocols.join(" "), key: r.keyAlg, ip: r.ip, port: r.port }), hostIds: (r) => [r.hostId] };
    }
    case "domain": {
      const rows = ea.domains.map((d) => ({ ...d, _subs: ea.subdomains.filter((s) => s.domainId === d.id).length, _exp: daysLeft(d.expires), _testing: testingOf(ov, d.id, d.testing) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.domain} ${r.registrar} ${r.registrant ?? ""}`, fields: (r) => ({ days: r._exp, registrar: r.registrar }),
        facets: [{ key: "dmarc", label: "DMARC", get: (r) => r.dmarc ?? "unknown" }, { key: "dnssec", label: "DNSSEC", get: (r) => yn(r.dnssec) }, { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v }, { key: "lob", label: "LOB", get: (r) => r.lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "d", header: "Domain", render: (r) => <Cell sub={r.registrant}>{r.domain}</Cell>, sort: (r) => r.domain },
          { key: "subs", header: "Sub-domains", render: (r) => <span className="mono small">{r._subs}</span>, sort: (r) => r._subs },
          { key: "reg", header: "Registrar", render: (r) => <Cell>{r.registrar}</Cell>, sort: (r) => r.registrar },
          { key: "exp", header: "Expires", render: (r) => <span className="small" style={{ color: r._exp < 30 ? "var(--crit)" : undefined }}>{dateShort(r.expires)}{r._exp < 0 ? " · lapsed" : ` · ${r._exp}d`}</span>, sort: (r) => r._exp },
          { key: "mail", header: "SPF / DMARC", render: (r) => <span className="small">{r.spf ?? "—"} / <span style={{ color: !["quarantine", "reject"].includes(r.dmarc ?? "") ? "var(--high)" : undefined }}>{r.dmarc ?? "—"}</span></span> },
          { key: "sec", header: "DNSSEC", render: (r) => (r.dnssec ? <span className="ea-pill live">Signed</span> : <span className="ea-pill">Unsigned</span>), sort: (r) => (r.dnssec ? 1 : 0) },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "lob", header: "LOB", render: (r) => <LobTag id={r.lob} />, sort: (r) => lobName(r.lob) },
        ],
        csv: (r) => ({ domain: r.domain, registrar: r.registrar, registrant: r.registrant ?? "", expires: r.expires, subdomains: r._subs, spf: r.spf ?? "", dmarc: r.dmarc ?? "", dnssec: r.dnssec }), testingId: (r) => r.id };
    }
    case "subdomain": {
      const rows = ea.subdomains.map((s) => ({ ...s, _to: ea.takeovers.find((t) => t.host === s.host), _testing: testingOf(ov, s.id, s.testing) }));
      return { rows, key: (r) => r.id, text: (r) => `${r.host} ${r.cname ?? ""} ${r.ips.join(" ")} ${r.source.join(" ")}`, fields: (r) => ({ ip: r.ips.join(","), cname: r.cname }),
        facets: [{ key: "live", label: "Answers", get: (r) => yn(r.live) }, { key: "cname", label: "Record", get: (r) => (r.cname ? "CNAME" : "A/AAAA") }, { key: "takeover", label: "Takeover risk", get: (r) => (r._to ? r._to.fingerprint : "none") }, { key: "source", label: "Source", get: (r) => r.source },
          { key: "attribution", label: "Attribution", get: (r) => r.attribution }, { key: "testing", label: "Testing status", get: (r) => r._testing, labelOf: (v) => TESTING_LABEL[v as TestingStatus] ?? v }],
        columns: [
          { key: "h", header: "Sub-domain", render: (r) => <Cell sub={r.cname ? `CNAME ${r.cname}` : r.ips.join(", ") || "no address"}>{r.host}</Cell>, sort: (r) => r.host },
          { key: "live", header: "Live", render: (r) => (r.live ? <span className="ea-pill live">Answers</span> : <span className="ea-pill">Silent</span>), sort: (r) => (r.live ? 1 : 0), width: 90 },
          { key: "to", header: "Takeover", render: (r) => (r._to ? <span className={`ea-pill ${r._to.fingerprint === "confirmed" ? "bad" : "demo"}`}>{cap(r._to.fingerprint)} · {r._to.service}</span> : null), sort: (r) => (r._to ? 1 : 0) },
          { key: "src", header: "Sources", render: (r) => <span className="small muted">{r.source.join(", ")}</span> },
          { key: "testing", header: "Testing", render: (r) => <TestingPill s={r._testing} />, sort: (r) => r._testing },
          { key: "first", header: "First seen", render: (r) => <span className="small muted">{dateShort(r.firstSeen)}</span>, sort: (r) => r.firstSeen },
        ],
        csv: (r) => ({ host: r.host, ips: r.ips.join(" "), cname: r.cname ?? "", live: r.live, sources: r.source.join(" "), takeover: r._to?.fingerprint ?? "", first_seen: r.firstSeen }), testingId: (r) => r.id,
        hostIds: (r) => ea.hosts.filter((h) => r.ips.includes(h.ip)).map((h) => h.id) };
    }
    case "netblock":
      return { rows: ea.netblocks, key: (r) => r.id, text: (r) => `${r.cidr} ${r.asn} ${r.holder} ${r.netname}`, fields: (r) => ({ asn: r.asn, risk: r.risk, country: r.country }),
        facets: [{ key: "asn", label: "ASN", get: (r) => r.asn }, { key: "registry", label: "Registry", get: (r) => r.registry }, { key: "country", label: "Country", get: (r) => r.country }],
        columns: [
          { key: "c", header: "Netblock", render: (r) => <Cell mono sub={r.netname}>{r.cidr}</Cell>, sort: (r) => r.cidr },
          { key: "asn", header: "ASN", render: (r) => <Cell sub={r.holder}>{r.asn}</Cell>, sort: (r) => r.asn },
          { key: "h", header: "Live hosts", render: (r) => <span className="mono small">{r.hosts.length}</span>, sort: (r) => r.hosts.length },
          { key: "p", header: "Services", render: (r) => <span className="mono small">{r.ports}</span>, sort: (r) => r.ports },
          { key: "risk", header: "Highest risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "reg", header: "Registry", render: (r) => <span className="small">{r.registry} · {r.country}</span> },
          { key: "seed", header: "Seed", render: (r) => <Cell>{r.seed ?? "—"}</Cell> },
        ],
        csv: (r) => ({ cidr: r.cidr, asn: r.asn, holder: r.holder, netname: r.netname, hosts: r.hosts.length, services: r.ports, risk: r.risk }), hostIds: (r) => r.hosts };
    case "asn":
      return { rows: ea.asns, key: (r) => r.id, text: (r) => `${r.asn} ${r.holder}`, fields: (r) => ({ risk: r.risk, country: r.country }),
        facets: [{ key: "seeded", label: "Seeded", get: (r) => yn(r.seeded) }, { key: "country", label: "Country", get: (r) => r.country }],
        columns: [
          { key: "a", header: "ASN", render: (r) => <Cell sub={r.holder}>{r.asn}</Cell>, sort: (r) => r.asn },
          { key: "p", header: "Prefixes with hosts", render: (r) => <span className="mono small">{r.prefixes.join(", ")}</span> },
          { key: "h", header: "Hosts", render: (r) => <span className="mono small">{r.hosts.length}</span>, sort: (r) => r.hosts.length },
          { key: "risk", header: "Highest risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "s", header: "Seeded", render: (r) => (r.seeded ? <span className="ea-pill live">Expanded</span> : <span className="ea-pill">Not a seed</span>) },
        ],
        csv: (r) => ({ asn: r.asn, holder: r.holder, country: r.country, prefixes: r.prefixes.join(" "), hosts: r.hosts.length }), hostIds: (r) => r.hosts };
    case "technology":
      return { rows: ea.techs, key: (r) => r.id, text: (r) => `${r.name} ${r.category} ${r.versions.join(" ")}`, fields: (r) => ({ tech: r.name, hosts: r.hosts.length }),
        facets: [{ key: "category", label: "Category", get: (r) => r.category }, { key: "outdated", label: "Vulnerable version", get: (r) => yn(r.outdated) }, { key: "kev", label: "KEV", get: (r) => yn(r.kev > 0) }],
        columns: [
          { key: "n", header: "Technology", render: (r) => <span className="row" style={{ gap: 8 }}><Brand name={vendorOf(r.name) ?? r.name}>{r.name}</Brand></span>, sort: (r) => r.name },
          { key: "c", header: "Category", render: (r) => <span className="small">{r.category}</span>, sort: (r) => r.category },
          { key: "v", header: "Versions", render: (r) => <span className="mono small ellipsis" title={r.versions.join(", ")}>{r.versions.slice(0, 3).join(", ") || "—"}{r.versions.length > 3 ? ` +${r.versions.length - 3}` : ""}</span> },
          { key: "h", header: "Hosts", render: (r) => <span className="mono small">{r.hosts.length}</span>, sort: (r) => r.hosts.length },
          { key: "f", header: "Vulnerable", render: (r) => (r.kev ? <span className="ea-pill bad">{r.kev} KEV</span> : r.findings ? <span className="ea-pill demo">{r.findings} finding(s)</span> : <span className="muted small">—</span>), sort: (r) => r.kev * 100 + r.findings },
        ],
        csv: (r) => ({ technology: r.name, category: r.category, versions: r.versions.join(" "), hosts: r.hosts.length, services: r.services, webapps: r.webapps, findings: r.findings, kev: r.kev }), hostIds: (r) => r.hosts };
    case "cloud":
      return { rows: ea.cloud, key: (r) => r.id, text: (r) => `${r.name} ${r.provider} ${r.kind} ${r.account} ${r.region} ${r.url ?? ""}`, fields: (r) => ({ risk: r.risk, provider: r.provider, lob: r.lob }),
        facets: [{ key: "provider", label: "Provider", get: (r) => r.provider }, { key: "kind", label: "Kind", get: (r) => r.kind }, { key: "public", label: "Public", get: (r) => yn(r.public) }, { key: "sanctioned", label: "Sanctioned", get: (r) => yn(r.sanctioned) }, { key: "lob", label: "LOB", get: (r) => r.lob, labelOf: LOB_LABEL }],
        columns: [
          { key: "n", header: "Resource", render: (r) => <Cell sub={`${r.kind} · ${r.account}`}>{r.name}</Cell>, sort: (r) => r.name },
          { key: "p", header: "Provider", render: (r) => <Brand name={r.provider === "Google Cloud" ? "gcp" : r.provider === "AWS" ? "aws" : r.provider === "Azure" ? "azure" : "Cloudflare"}>{r.provider}</Brand>, sort: (r) => r.provider },
          { key: "reg", header: "Region", render: (r) => <span className="small">{r.region}</span> },
          { key: "pub", header: "Exposure", render: (r) => (r.public ? <span className="ea-pill demo">Public</span> : <span className="ea-pill">Private</span>) },
          { key: "s", header: "Sanctioned", render: (r) => (r.sanctioned ? <span className="ea-pill live">Managed</span> : <span className="ea-pill bad">Shadow IT</span>), sort: (r) => (r.sanctioned ? 1 : 0) },
          { key: "risk", header: "Risk", render: (r) => <RiskMeter v={r.risk} />, sort: (r) => r.risk },
          { key: "i", header: "Issue", render: (r) => <Cell>{r.issue ?? "—"}</Cell> },
        ],
        csv: (r) => ({ name: r.name, provider: r.provider, kind: r.kind, account: r.account, region: r.region, public: r.public, sanctioned: r.sanctioned, risk: r.risk, issue: r.issue ?? "" }) };
  }
}

/* ---------------------------------------------------------------- search language */
const OPS = /^([a-z_]+)(:|>=|<=|>|<|=)(.+)$/i;
export function matchQuery(q: string, text: string, fields: Record<string, string | number | undefined>): boolean {
  const toks = q.match(/(?:[^\s"]+|"[^"]*")+/g) ?? [];
  return toks.every((raw) => {
    const neg = raw.startsWith("-") && raw.length > 1;
    const tok = (neg ? raw.slice(1) : raw).replace(/"/g, "");
    const m = tok.match(OPS);
    let ok: boolean;
    if (m && m[1].toLowerCase() in fields) {
      const v = fields[m[1].toLowerCase()];
      const want = m[3].toLowerCase();
      if (m[2] === ":" || m[2] === "=") ok = want.split(",").some((w) => String(v ?? "").toLowerCase().split(",").some((x) => x === w || (m[2] === ":" && x.includes(w))));
      else { const n = Number(v), w = Number(want); ok = !Number.isNaN(n) && (m[2] === ">=" ? n >= w : m[2] === "<=" ? n <= w : m[2] === ">" ? n > w : n < w); }
    } else ok = text.toLowerCase().includes(tok.toLowerCase());
    return neg ? !ok : ok;
  });
}

/* ---------------------------------------------------------------- page */
const lowerLabel = (t: AssetType) => ASSET_LABEL[t].replace(/^([A-Z])([a-z])/, (_, a: string, b: string) => a.toLowerCase() + b);

export function AssetsPage() {
  const ea = useEa();
  const toast = useToast();
  const ov = overlaySlice.use();
  const assets = assetsSlice.use();
  const views = viewsSlice.use();
  const [sp, setSp] = useSearchParams();
  const type = (TYPES.includes(sp.get("type") as AssetType) ? sp.get("type") : "ip") as AssetType;
  const q = sp.get("q") ?? "";
  const layout = sp.get("layout") === "gallery" && type === "webapp" ? "gallery" : "table";
  const [sel, setSel] = useState<string[]>([]);
  const [saveOpen, setSaveOpen] = useState(false);
  const [hidden, setHidden] = useState<Record<string, string[]>>({});
  const cfg = useMemo(() => cfgFor(type, ea, ov, assets), [type, ea, ov, assets]);
  const filters: Record<string, string[]> = {};
  for (const f of cfg.facets) { const v = sp.get(f.key); if (v) filters[f.key] = v.split(","); }
  const legacy = { risky: sp.get("risky") };
  const rows = useMemo(() => cfg.rows.filter((r) => {
    if (q && !matchQuery(q, cfg.text(r), cfg.fields(r))) return false;
    for (const f of cfg.facets) { const want = filters[f.key]; if (!want?.length) continue; const v = f.get(r); const vs = Array.isArray(v) ? v : [v ?? ""]; if (!vs.some((x) => want.includes(String(x)))) return false; }
    if (legacy.risky && type === "service" && r.risk < 70) return false;
    return true;
  }), [cfg, q, JSON.stringify(filters), legacy.risky, type]); // eslint-disable-line react-hooks/exhaustive-deps
  const setParam = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); if (k !== "view") n.delete("view"); setSp(n, { replace: true }); setSel([]); };
  const setType = (t: AssetType) => setSp(new URLSearchParams({ type: t }), { replace: false });
  const applyView = (v: SavedView) => { const n = new URLSearchParams({ type: v.type, view: v.id }); if (v.q) n.set("q", v.q); for (const [k, vals] of Object.entries(v.filters)) n.set(k, vals.join(",")); setSp(n); setSel([]); };
  const activeView = views.find((v) => v.id === sp.get("view"));
  const typeViews = views.filter((v) => v.type === type);
  const counts: Record<AssetType, number> = { domain: ea.domains.length, subdomain: ea.subdomains.length, ip: ea.hosts.length, netblock: ea.netblocks.length, asn: ea.asns.length, cloud: ea.cloud.length, webapp: ea.web.length, service: ea.ports.filter((p) => p.state === "open").length, technology: ea.techs.length, certificate: ea.certs.length };
  const hiddenCols = hidden[type] ?? [];
  const columns = cfg.columns.map((c) => ({ ...c, hidden: hiddenCols.includes(c.key) }));
  const selRows = rows.filter((r) => sel.includes(cfg.key(r)));
  const run = async (p: Promise<{ ok: boolean; message: string }> | { ok: boolean; message: string }) => { const r = await p; toast(r.message, r.ok ? "check" : "alert"); if (r.ok) setSel([]); };
  const selHostIds = [...new Set(selRows.flatMap((r) => cfg.hostIds?.(r) ?? []))];
  const selHosts = selHostIds.map((id) => ea.hostById.get(id)).filter(Boolean) as NonNullable<ReturnType<typeof ea.hostById.get>>[];
  const active = Object.entries(filters).filter(([, v]) => v.length);
  const emptyNote = ea.mode === "remote" && (type === "cloud") ? "The EASM server has no cloud inventory route. Cloud resources show here when a cloud connector feeds them." : undefined;

  const toolbar = (
    <div className="ea-toolbar">
      <SearchInput value={q} onChange={(v) => setParam("q", v || null)} placeholder={type === "ip" ? "Search, or port:443 risk>=70 lob:lob-core -tag:cloud" : type === "service" ? "Search, or port:3868,2905 proto:sctp risk>=70" : "Search, or field:value"} style={{ width: 360 }} />
      {cfg.facets.map((f) => {
        const vals = new Map<string, number>();
        for (const r of cfg.rows) { const v = f.get(r); for (const x of Array.isArray(v) ? v : [v]) if (x !== undefined && x !== "") vals.set(String(x), (vals.get(String(x)) ?? 0) + 1); }
        return <FilterChip key={f.key} label={f.label} searchable={vals.size > 8} options={[...vals.entries()].sort((a, b) => b[1] - a[1]).map(([v, n]) => ({ value: v, label: f.labelOf ? f.labelOf(v) : v === "yes" ? "Yes" : v === "no" ? "No" : v, count: n }))} selected={filters[f.key] ?? []} onChange={(v) => setParam(f.key, v.length ? v.join(",") : null)} />;
      })}
      <span className="spacer" />
      <Popover align="right" width={240} trigger={({ toggle }) => <button className="btn sm" onClick={toggle}><Icon name="columns" size={14} />Columns</button>}>
        <div className="menu-list">{cfg.columns.map((c) => <label key={c.key} className="menu-item" style={{ gap: 8 }}><input type="checkbox" checked={!hiddenCols.includes(c.key)} onChange={(e) => setHidden((h) => ({ ...h, [type]: e.target.checked ? hiddenCols.filter((x) => x !== c.key) : [...hiddenCols, c.key] }))} />{c.header}</label>)}</div>
      </Popover>
      {type === "webapp" && <div className="seg sm"><button className={layout === "table" ? "on" : ""} onClick={() => setParam("layout", null)} aria-label="Table"><Icon name="table" size={14} /></button><button className={layout === "gallery" ? "on" : ""} onClick={() => setParam("layout", "gallery")} aria-label="Screenshots"><Icon name="grid" size={14} /></button></div>}
    </div>
  );

  return (
    <EaFrame wide>
      <PageHeader title="Asset inventory" crumbs={[{ label: "External ASM", to: "/easm" }, { label: "Inventory" }]} actions={<>
        <CopyMenu what={lowerLabel(type)} rows={() => rows.map(cfg.csv)} />
        <button className="btn" onClick={() => setSaveOpen(true)}><Icon name="bookmark" size={14} />Save view</button>
      </>} />
      <div className="ea-typestrip" role="tablist" aria-label="Asset type">
        {TYPES.map((t) => (
          <button key={t} role="tab" aria-selected={t === type} className={t === type ? "on" : ""} onClick={() => setType(t)}>
            <Icon name={ASSET_ICON[t]} size={16} /><span className="n">{fmtN(counts[t])}</span><span className="l">{ASSET_LABEL[t]}</span>
          </button>
        ))}
      </div>
      <div className="ea-views">
        <span className="xs muted">Views</span>
        <button className={`ea-view ${!activeView && !active.length && !q ? "on" : ""}`} onClick={() => setType(type)}>All {lowerLabel(type)}</button>
        {typeViews.map((v) => (
          <span key={v.id} className={`ea-view ${activeView?.id === v.id ? "on" : ""}`}>
            <button onClick={() => applyView(v)} title={v.locked ? "Pre-made view (locked)" : `Saved by ${personName(v.by)}`}>{v.locked && <Icon name="lock" size={11} />}{v.name}</button>
            {!v.locked && <button className="x" aria-label={`Delete view ${v.name}`} onClick={() => { viewsSlice.set((l) => l.filter((x) => x.id !== v.id)); toast("View deleted"); }}><Icon name="x" size={11} /></button>}
          </span>
        ))}
      </div>
      {(active.length > 0 || q) && (
        <div className="ea-chips">
          {q && <ChipX label={<>Search: <b>{q}</b></>} onClear={() => setParam("q", null)} />}
          {active.map(([k, v]) => { const f = cfg.facets.find((x) => x.key === k); return <ChipX key={k} label={<>{f?.label ?? k}: <b>{v.map((x) => (f?.labelOf ? f.labelOf(x) : x)).join(", ")}</b></>} onClear={() => setParam(k, null)} />; })}
          <button className="btn sm ghost" onClick={() => setType(type)}>Clear all</button>
        </div>
      )}
      {sel.length > 0 && (
        <div className="ea-bulk">
          <span className="strong">{sel.length} selected</span>
          {cfg.testingId && <EaMenu button="btn" label="Testing status" icon="checkSquare" items={(["approved", "not-reviewed", "not-approved", "saas", "rejected"] as TestingStatus[]).map((s) => ({ label: TESTING_LABEL[s], onClick: () => void run(setTesting(selRows.map((r) => cfg.testingId!(r)!).filter(Boolean), s)) }))} />}
          {type === "ip" && <button className="btn sm" onClick={() => void Promise.all(selHosts.map((h) => setHostWatch(h.id, h.ip, true))).then(() => toast(`${selHosts.length} added to the watchlist`, "star"))}><Icon name="star" size={13} />Watch</button>}
          {selHosts.length > 0 && <button className="btn sm" onClick={() => void run(startScan({ targetId: selHosts[0].targetId, mode: "full", deep: false, ips: selHosts.map((h) => h.ip) }))}><Icon name="refresh" size={13} />Re-scan {selHosts.length} host(s)</button>}
          {selHosts.length > 0 && <button className="btn sm" onClick={() => { const fs = ea.findings.filter((f) => selHostIds.includes(f.hostId) && isOpen(f)); void run(createTickets(fs.map((f) => ({ refKind: "finding", refId: f.id, title: f.name, severity: f.severity, owner: f.owner })), "jira")); }}><Icon name="ticket" size={13} />Ticket open exposures</button>}
          <span className="spacer" />
          <button className="btn sm ghost" onClick={() => setSel([])}>Clear</button>
        </div>
      )}
      {ea.loading && !cfg.rows.length ? <div className="card ea-loading"><span className="ea-pulse" /> Loading {lowerLabel(type)} from the EASM server…</div> : layout === "gallery" ? (
        <div className="card" style={{ padding: 12 }}>
          {toolbar}
          <div className="ea-gallery">
            {rows.slice(0, 120).map((w) => (
              <button key={w.id} className="ea-shotcard" onClick={() => openEntity("webapp", w.id)}>
                <Shot url={w.url} title={w.title} seed={w.shot} status={w.status} file={w.shotFile} />
                <div className="row small" style={{ gap: 6, marginTop: 6 }}><span className="mono ellipsis grow">{w.url.replace(/^https?:\/\//, "")}</span><GradeBadge g={w.tlsGrade} /></div>
              </button>
            ))}
            {!rows.length && <div className="ea-empty-sm">No web apps match these filters.</div>}
          </div>
        </div>
      ) : (
        <DataTable rows={rows} columns={columns} rowKey={cfg.key} onRowClick={(r) => openEntity(type, cfg.key(r))} selectable={!!(cfg.testingId || cfg.hostIds)} selected={sel} onSelectedChange={setSel} pageSize={50} toolbar={toolbar} maxHeight="calc(100vh - 380px)"
          initialSort={type === "ip" || type === "service" || type === "cloud" ? { key: "risk", dir: "desc" } : type === "certificate" ? { key: "exp", dir: "asc" } : undefined}
          empty={<div className="ea-empty-sm">{emptyNote ?? (cfg.rows.length ? "Nothing matches these filters." : ea.mode === "remote" && ea.errors.length ? `The EASM server did not answer: ${ea.errors[0].error}. Use Reload above once it is back.` : ea.mode === "remote" ? "The server returned no records of this type yet. Run a scan on a seed." : "No records of this type.")}</div>}
          footerExtra={rows.length !== cfg.rows.length ? <span className="xs muted">{fmtN(cfg.rows.length - rows.length)} hidden by filters</span> : undefined} />
      )}
      {saveOpen && <SaveViewModal type={type} q={q} filters={filters} onClose={() => setSaveOpen(false)} onSaved={applyView} />}
    </EaFrame>
  );
}

function SaveViewModal({ type, q, filters, onClose, onSaved }: { type: AssetType; q: string; filters: Record<string, string[]>; onClose: () => void; onSaved: (v: SavedView) => void }) {
  const [name, setName] = useState("");
  const toast = useToast();
  const n = Object.values(filters).filter((v) => v.length).length + (q ? 1 : 0);
  const save = () => { const v: SavedView = { id: uid("sv"), type, name: name.trim(), q, filters, by: currentUser(), createdAt: new Date().toISOString() }; viewsSlice.set((l) => [...l, v]); toast(`View “${v.name}” saved`, "bookmark"); onSaved(v); onClose(); };
  return (
    <Modal open onClose={onClose} title={`Save a view of ${lowerLabel(type)}`} size="small" footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!name.trim()} onClick={save}>Save view</button></>}>
      <Field label="Name"><input className="input" autoFocus value={name} maxLength={60} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && name.trim() && save()} placeholder="e.g. Billing hosts with risk 60+" /></Field>
      <div className="small muted">{n ? `Saves the search and ${n} filter${n === 1 ? "" : "s"}.` : "No filters are set — the view will show every record of this type."} Views are kept in this browser.</div>
    </Modal>
  );
}
