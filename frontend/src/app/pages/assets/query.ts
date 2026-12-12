/**
 * Query language for the search console and smart classes.
 *
 *   FIND <Class | *> [WITH <cond>] [THAT <verb> <Class> [WITH <cond>]]... [RETURN a, b] [LIMIT n]
 *   cond := term ((AND | OR) term)*, parentheses allowed, AND binds tighter than OR
 *   term := property op value      op := = != > >= < <= ~= (contains)
 *   value := 'text' | "text" | number | true | false | null
 */
import { lobsSlice, vulnsSlice } from "../../data/core";
import { compare, resolveProp, type EntityClass, type Graphable, type Op, type Rec, type Val } from "./model";

export class QueryError extends Error { constructor(msg: string, public pos?: number) { super(msg); } }

type Tok = { t: "word" | "str" | "num" | "op" | "lp" | "rp" | "comma" | "star"; v: string; pos: number };
function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "'" || c === '"') {
      const j = src.indexOf(c, i + 1);
      if (j === -1) throw new QueryError(`Unclosed quote starting at position ${i + 1}`, i);
      out.push({ t: "str", v: src.slice(i + 1, j), pos: i }); i = j + 1; continue;
    }
    const two = src.slice(i, i + 2);
    if (["!=", ">=", "<=", "~="].includes(two)) { out.push({ t: "op", v: two, pos: i }); i += 2; continue; }
    if (c === "=" || c === ">" || c === "<") { out.push({ t: "op", v: c, pos: i }); i++; continue; }
    if (c === "(") { out.push({ t: "lp", v: c, pos: i }); i++; continue; }
    if (c === ")") { out.push({ t: "rp", v: c, pos: i }); i++; continue; }
    if (c === ",") { out.push({ t: "comma", v: c, pos: i }); i++; continue; }
    if (c === "*") { out.push({ t: "star", v: c, pos: i }); i++; continue; }
    const m = /^-?\d+(\.\d+)?(?![\w.-])/.exec(src.slice(i));
    if (m) { out.push({ t: "num", v: m[0], pos: i }); i += m[0].length; continue; }
    const w = /^[A-Za-z0-9_.:#/@-]+/.exec(src.slice(i));
    if (w) { out.push({ t: "word", v: w[0], pos: i }); i += w[0].length; continue; }
    throw new QueryError(`Unexpected character "${c}" at position ${i + 1}`, i);
  }
  return out;
}

export type Cond = { kind: "and" | "or"; items: Cond[] } | { kind: "term"; prop: string; op: Op; value: Val };
export interface Rel { verb: string; target: EntityClass[]; cond?: Cond; negate: boolean }
export interface Parsed { target: EntityClass[]; targetLabel: string; cond?: Cond; rels: Rel[]; ret?: string[]; limit?: number }

const CLASS_ALIASES: Record<string, EntityClass[]> = {
  unifieddevice: ["UnifiedDevice"], device: ["UnifiedDevice"], devices: ["UnifiedDevice"], host: ["UnifiedDevice"], hosts: ["UnifiedDevice"], asset: ["UnifiedDevice", "UnifiedIdentity"], assets: ["UnifiedDevice", "UnifiedIdentity"], server: ["UnifiedDevice"], servers: ["UnifiedDevice"],
  unifiedidentity: ["UnifiedIdentity"], identity: ["UnifiedIdentity"], identities: ["UnifiedIdentity"], user: ["UnifiedIdentity"], users: ["UnifiedIdentity"], account: ["UnifiedIdentity"],
  unifiedvulnerability: ["UnifiedVulnerability"], vulnerability: ["UnifiedVulnerability"], vulnerabilities: ["UnifiedVulnerability"], vuln: ["UnifiedVulnerability"], vulns: ["UnifiedVulnerability"], finding: ["UnifiedVulnerability"], findings: ["UnifiedVulnerability"], cve: ["UnifiedVulnerability"],
};
const ALL_CLASSES: EntityClass[] = ["UnifiedDevice", "UnifiedIdentity", "UnifiedVulnerability"];
const KEYWORDS = new Set(["find", "with", "that", "return", "limit", "and", "or", "not"]);

export function parseQuery(src: string): Parsed {
  const toks = lex(src);
  let i = 0;
  const peek = () => toks[i];
  const isKw = (k: string) => peek()?.t === "word" && peek()!.v.toLowerCase() === k;
  const expect = (k: string) => { if (!isKw(k)) throw new QueryError(`Expected ${k.toUpperCase()}${peek() ? ` but found "${peek()!.v}"` : " at end of query"}`, peek()?.pos); i++; };
  const end = peek() ? undefined : 0;
  if (end === 0) throw new QueryError("Type a query, for example FIND UnifiedDevice WITH public = true");
  expect("find");
  const readClass = (): { cls: EntityClass[]; label: string } => {
    const t = peek();
    if (!t) throw new QueryError("Expected a class after FIND, such as UnifiedDevice or *");
    if (t.t === "star") { i++; return { cls: ALL_CLASSES, label: "*" }; }
    if (t.t !== "word") throw new QueryError(`Expected a class name but found "${t.v}"`, t.pos);
    const cls = CLASS_ALIASES[t.v.toLowerCase()];
    if (!cls) throw new QueryError(`Unknown class "${t.v}". Use UnifiedDevice, UnifiedIdentity, UnifiedVulnerability or *`, t.pos);
    i++;
    return { cls, label: t.v };
  };
  const root = readClass();
  const readValue = (): Val => {
    const t = peek();
    if (!t) throw new QueryError("Expected a value at end of query");
    i++;
    if (t.t === "str") return t.v;
    if (t.t === "num") return Number(t.v);
    if (t.t === "word") {
      const l = t.v.toLowerCase();
      if (l === "true") return true;
      if (l === "false") return false;
      if (l === "null" || l === "undefined") return null;
      return t.v;
    }
    throw new QueryError(`Expected a value but found "${t.v}"`, t.pos);
  };
  const readTerm = (): Cond => {
    const t = peek();
    if (!t) throw new QueryError("Expected a condition at end of query");
    if (t.t === "lp") { i++; const c = readOr(); if (peek()?.t !== "rp") throw new QueryError("Missing closing parenthesis", peek()?.pos); i++; return c; }
    if (t.t !== "word" || KEYWORDS.has(t.v.toLowerCase())) throw new QueryError(`Expected a property name but found "${t.v}"`, t.pos);
    const prop = resolveProp(t.v);
    if (!prop) throw new QueryError(`Unknown property "${t.v}"`, t.pos);
    i++;
    const o = peek();
    if (!o || o.t !== "op") {
      // bare boolean property: "WITH public"
      return { kind: "term", prop, op: "=", value: true };
    }
    i++;
    return { kind: "term", prop, op: o.v as Op, value: readValue() };
  };
  const readAnd = (): Cond => {
    const items = [readTerm()];
    while (isKw("and")) { i++; items.push(readTerm()); }
    return items.length === 1 ? items[0] : { kind: "and", items };
  };
  const readOr = (): Cond => {
    const items = [readAnd()];
    while (isKw("or")) { i++; items.push(readAnd()); }
    return items.length === 1 ? items[0] : { kind: "or", items };
  };
  const out: Parsed = { target: root.cls, targetLabel: root.label, rels: [] };
  if (isKw("with")) { i++; out.cond = readOr(); }
  while (isKw("that")) {
    i++;
    let negate = false;
    const verbs: string[] = [];
    while (peek()?.t === "word" && !CLASS_ALIASES[peek()!.v.toLowerCase()] && !KEYWORDS.has(peek()!.v.toLowerCase())) { verbs.push(peek()!.v.toUpperCase()); i++; }
    if (isKw("not")) { negate = true; i++; }
    while (peek()?.t === "word" && !CLASS_ALIASES[peek()!.v.toLowerCase()] && !KEYWORDS.has(peek()!.v.toLowerCase())) { verbs.push(peek()!.v.toUpperCase()); i++; }
    if (!verbs.length) verbs.push("HAS");
    const tgt = readClass();
    const rel: Rel = { verb: verbs.join(" "), target: tgt.cls, negate };
    if (isKw("with")) { i++; rel.cond = readOr(); }
    out.rels.push(rel);
  }
  if (isKw("return")) {
    i++;
    const fields: string[] = [];
    if (peek()?.t === "star") { i++; }
    else {
      do {
        if (peek()?.t === "comma") i++;
        const t = peek();
        if (!t || t.t !== "word") throw new QueryError("Expected a property name after RETURN", t?.pos);
        const p = resolveProp(t.v);
        if (!p) throw new QueryError(`Unknown property "${t.v}" in RETURN`, t.pos);
        fields.push(p); i++;
      } while (peek()?.t === "comma");
      out.ret = fields;
    }
  }
  if (isKw("limit")) {
    i++;
    const t = peek();
    if (!t || t.t !== "num") throw new QueryError("LIMIT needs a number", t?.pos);
    out.limit = Math.max(1, Math.min(5000, Math.floor(Number(t.v)))); i++;
  }
  if (peek()) throw new QueryError(`Unexpected "${peek()!.v}" at position ${peek()!.pos + 1}`, peek()!.pos);
  return out;
}

export function evalCond(c: Cond | undefined, r: Rec): boolean {
  if (!c) return true;
  if (c.kind === "term") return compare(r, c.prop, c.op, c.value);
  return c.kind === "and" ? c.items.every((x) => evalCond(x, r)) : c.items.some((x) => evalCond(x, r));
}

/** Entities related to `r` in any of `target` classes. Relationships come from findings and ownership only;
 *  two devices are never related or merged because they report the same IP. */
export function related(r: Rec, target: EntityClass[], g: Graphable): Rec[] {
  const out: Rec[] = [];
  const want = new Set(target);
  const get = (id: string) => g.byId.get(id);
  if (r._class === "UnifiedDevice") {
    if (want.has("UnifiedVulnerability")) for (const v of g.vulnsByAsset.get(r.id) ?? []) { const x = get(v.id); if (x) out.push(x); }
    if (want.has("UnifiedIdentity") && r.owner) for (const x of g.records) if (x._class === "UnifiedIdentity" && !x.nhi && x.email === r.owner) out.push(x);
  } else if (r._class === "UnifiedIdentity") {
    if (r.email && (want.has("UnifiedDevice") || want.has("UnifiedVulnerability"))) {
      const owned = g.records.filter((x) => x._class === "UnifiedDevice" && x.owner === r.email);
      if (want.has("UnifiedDevice")) out.push(...owned);
      if (want.has("UnifiedVulnerability")) { const seen = new Set<string>(); for (const d of owned) for (const v of g.vulnsByAsset.get(d.id) ?? []) if (!seen.has(v.id)) { seen.add(v.id); const x = get(v.id); if (x) out.push(x); } }
    }
  } else {
    const v = g.scored.find((x) => x.id === r.id);
    const devs = (v?.assetIds ?? []).map(get).filter(Boolean) as Rec[];
    if (want.has("UnifiedDevice")) out.push(...devs);
    if (want.has("UnifiedIdentity")) { const emails = new Set(devs.map((d) => d.owner)); for (const x of g.records) if (x._class === "UnifiedIdentity" && !x.nhi && emails.has(x.email)) out.push(x); }
  }
  return out;
}

export interface QueryResult { parsed: Parsed; rows: Rec[]; total: number; ms: number; links: Map<string, Rec[]>; columns: string[] }

const DEFAULT_COLS: Record<string, string[]> = {
  UnifiedDevice: ["displayName", "nodeType", "oem", "lob", "edrInstalled", "hostType", "ip", "openVulnCount", "maxRisk"],
  UnifiedIdentity: ["displayName", "_class", "email", "mfa", "privileged", "nhiType", "aiPlatform", "lob"],
  UnifiedVulnerability: ["displayName", "_class", "title", "severity", "cvss", "risk", "kev", "status", "assetCount"],
  mixed: ["displayName", "_class", "lob", "lastSeen"],
};

export function runQuery(src: string, g: Graphable): QueryResult {
  const t0 = performance.now();
  const parsed = parseQuery(src);
  const set = new Set(parsed.target);
  const links = new Map<string, Rec[]>();
  const rows: Rec[] = [];
  for (const r of g.records) {
    if (!set.has(r._class)) continue;
    if (!evalCond(parsed.cond, r)) continue;
    let ok = true;
    for (const rel of parsed.rels) {
      const rs = related(r, rel.target, g).filter((x) => evalCond(rel.cond, x));
      if (rel.negate ? rs.length > 0 : rs.length === 0) { ok = false; break; }
      if (!rel.negate) links.set(r.id, [...(links.get(r.id) ?? []), ...rs.slice(0, 6)]);
    }
    if (ok) rows.push(r);
  }
  const total = rows.length;
  const limited = parsed.limit ? rows.slice(0, parsed.limit) : rows;
  const classes = new Set(limited.map((r) => r._class));
  const columns = parsed.ret?.length ? ["displayName", ...parsed.ret.filter((k) => k !== "displayName")] : DEFAULT_COLS[classes.size === 1 ? [...classes][0] : "mixed"];
  return { parsed, rows: limited, total, ms: Math.max(1, Math.round(performance.now() - t0)), links, columns };
}

/** Rebuild a canonical query string (used by smart classes). */
export function termToText(prop: string, op: Op, value: string) {
  if (op === "exists") return `${prop} != null`;
  if (op === "missing") return `${prop} = null`;
  const v = value.trim();
  const bare = /^(true|false|null|-?\d+(\.\d+)?)$/i.test(v);
  return `${prop} ${op} ${bare ? v : `'${v.replace(/'/g, "")}'`}`;
}

/* ------------------------------------------------------------------ plain English */
export interface Shortcut { label: string; test: RegExp; query: (m: RegExpMatchArray) => string }
export const SHORTCUTS: Shortcut[] = [
  { label: "critical vulns on internet facing devices", test: /critical.*(internet|public|exposed)|((internet|public|exposed).*critical)/i, query: () => "FIND UnifiedDevice WITH public = true THAT HAS UnifiedVulnerability WITH severity = 'Critical' AND status != 'resolved'" },
  { label: "kev vulnerabilities on crown jewels", test: /(kev|known exploited).*(crown|critical asset|criticality)/i, query: () => "FIND UnifiedDevice WITH criticality >= 5 THAT HAS UnifiedVulnerability WITH kev = true AND status != 'resolved'" },
  { label: "admins without mfa", test: /(admin|privileged).*(no|without|missing).*mfa|mfa.*(disabled|off)/i, query: () => "FIND UnifiedIdentity WITH privileged = true AND mfa = false AND nhi = false" },
  { label: "ai agents", test: /\b(ai|llm|agent|agents|openai|anthropic|bedrock|sagemaker)\b/i, query: () => "FIND UnifiedIdentity WITH nhi = true AND aiPlatform != null RETURN displayName, nhiType, aiPlatform, privileged, managed" },
  { label: "non-human identities", test: /non[- ]?human|service accounts?|\bnhi\b|\bbots?\b/i, query: () => "FIND UnifiedIdentity WITH nhi = true" },
  { label: "devices without EDR", test: /(no|without|missing) edr|edr (missing|not installed)/i, query: () => "FIND UnifiedDevice WITH edrInstalled = false RETURN displayName, nodeType, oem, lob, hostType, openVulnCount, maxRisk" },
  { label: "shared IPs (kept as separate assets)", test: /(shared|same|duplicate) ip/i, query: () => "FIND UnifiedDevice WITH sharedIpCount > 0 RETURN displayName, ip, lob, hostType, hypervisor, identityKey" },
  { label: "virtual machines on KVM hosts", test: /(vms?|virtual machines?|kvm|hypervisor)/i, query: () => "FIND UnifiedDevice WITH hostType = 'Virtual machine' RETURN displayName, hypervisor, ip, lob, nodeType" },
  { label: "unmanaged devices", test: /unmanaged|no agent/i, query: () => "FIND UnifiedDevice WITH managed = 'Unmanaged'" },
  { label: "unprotected devices", test: /unprotected/i, query: () => "FIND UnifiedDevice WITH protected = 'Unprotected'" },
  { label: "kev vulnerabilities", test: /\bkev\b|known exploited/i, query: () => "FIND UnifiedVulnerability WITH kev = true AND status != 'resolved'" },
  { label: "high risk vulnerabilities", test: /(high|top)[- ]risk|prioriti[sz]ed/i, query: () => "FIND UnifiedVulnerability WITH risk >= 70 AND status != 'resolved'" },
  { label: "internet facing devices", test: /internet|public|exposed/i, query: () => "FIND UnifiedDevice WITH public = true" },
  { label: "windows servers", test: /windows server/i, query: () => "FIND UnifiedDevice WITH osVersion ~= 'Windows Server'" },
  { label: "linux hosts", test: /\blinux\b/i, query: () => "FIND UnifiedDevice WITH os = 'Linux'" },
  { label: "critical vulnerabilities", test: /critical (vulns?|vulnerabilit)/i, query: () => "FIND UnifiedVulnerability WITH severity = 'Critical' AND status != 'resolved'" },
  { label: "devices with CVE", test: /(CVE-\d{4}-\d{3,7})/i, query: (m) => `FIND UnifiedDevice THAT HAS UnifiedVulnerability WITH cve = '${m[1].toUpperCase()}'` },
];

/** True when the text is written in the query language (FIND followed by a class or *). */
export function isQuery(t: string) {
  const m = /^find\s+(\*|[A-Za-z]+)/i.exec(t);
  // upper-case FIND or query keywords mean the user is writing the query language
  return !!m && (m[1] === "*" || !!CLASS_ALIASES[m[1].toLowerCase()] || /^FIND\b/.test(t) || /\b(WITH|THAT|RETURN|LIMIT)\b/.test(t));
}

/** Turn free text into a query: a known shortcut, a LOB name, a product, or a name search. */
export function interpret(text: string): { query: string; via: string } | null {
  let t = text.trim();
  if (!t || isQuery(t)) return null;
  t = t.replace(/^(find|show( me)?|list|get|search( for)?)\s+/i, "");
  for (const s of SHORTCUTS) { const m = t.match(s.test); if (m) return { query: s.query(m), via: s.label }; }
  const lob = lobsSlice.get().find((l) => t.toLowerCase().includes(l.name.toLowerCase()));
  if (lob) return { query: `FIND UnifiedDevice WITH lob = '${lob.name}'`, via: `assets in ${lob.name}` };
  const low = t.toLowerCase().replace(/\b(hosts?|devices?|assets?|servers?|vulns?|vulnerabilit(y|ies)|on|with|affected|by|running)\b/g, " ").replace(/\s+/g, " ").trim();
  if (low.length >= 3) {
    const product = [...new Set(vulnsSlice.get().map((v) => v.product))].find((p) => p.toLowerCase().includes(low) || low.includes(p.toLowerCase()));
    if (product) return { query: `FIND UnifiedDevice THAT HAS UnifiedVulnerability WITH product = '${product}'`, via: `devices affected by ${product}` };
  }
  const safe = t.replace(/['"]/g, "");
  return { query: `FIND * WITH displayName ~= '${safe}' OR hostname ~= '${safe}' OR ip ~= '${safe}' OR title ~= '${safe}' OR email ~= '${safe}' OR product ~= '${safe}'`, via: "a keyword search" };
}
