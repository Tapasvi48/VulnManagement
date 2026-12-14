/** ⌘K palette: jump to any page, vulnerability, asset, case or ticket. */
import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { Icon } from "../ui/icons";
import { useOverlayLayer } from "../ui/kit";
import { assetsSlice, casesSlice, ticketsSlice, vulnsSlice } from "../data/core";
import { RAIL } from "./rail";

interface Hit { group: string; label: string; sub?: string; to: string; icon: string; keys?: string }
const EXTRA: Hit[] = [
  { group: "Pages", label: "Vulnerability trends", sub: "Opened, closed and backlog over time", to: "/vulnerabilities?tab=trends", icon: "trending", keys: "history mttr" },
  { group: "Pages", label: "Prioritized vulnerabilities", to: "/vulnerabilities?tab=prioritized", icon: "flag" },
  { group: "Pages", label: "Remediation plans", to: "/vulnerabilities?tab=remediation", icon: "wrench" },
  { group: "Pages", label: "Vendor advisories", sub: "CSAF, OSV, GitHub, MSRC and PSIRT feeds matched to the estate", to: "/vulnerabilities/advisories", icon: "file", keys: "csaf osv ghsa msrc psirt advisory advisories cisco nokia ericsson juniper fortinet red hat php" },
  { group: "Pages", label: "New this week", sub: "New CVEs, KEV entries and advisories that hit the estate: create a case or run a Tenable scan", to: "/vulnerabilities/new", icon: "zap", keys: "new vulnerabilities inbox threat intel advisory kev nvd daily php scan tenable" },
  { group: "Pages", label: "Vendor buckets", sub: "Each OEM / MSP with every case it holds a ticket in", to: "/remediation/vendors", icon: "package", keys: "vendor oem msp bucket partner ericsson nokia accenture tickets" },
  { group: "Pages", label: "New remediation case", sub: "Open a case by hand: from CVEs to watch, vulnerabilities or an advisory", to: "/remediation/cases?new=1", icon: "plus", keys: "case new case manual watch cve create" },
  { group: "Pages", label: "Network inventory", sub: "Devices by node type, OEM, EDR coverage", to: "/inventory", icon: "server", keys: "devices nodes edr hosts" },
  { group: "Pages", label: "External ASM", sub: "Internet-facing assets and exposures", to: "/easm", icon: "globe", keys: "easm external attack surface domains" },
  { group: "Pages", label: "Attack surface", sub: "AI attack surface map", to: "/attack-surface", icon: "target", keys: "ai-asm asm" },
  { group: "Pages", label: "Cases", to: "/remediation/cases", icon: "checkCircle" },
  { group: "Pages", label: "Tickets", to: "/remediation/tickets", icon: "ticket", keys: "jira servicenow" },
  { group: "Pages", label: "Exceptions", to: "/remediation/exceptions", icon: "shield", keys: "risk acceptance" },
  { group: "Pages", label: "SLA deadlines", to: "/remediation/deadlines", icon: "clock" },
  { group: "Pages", label: "Partner portal", sub: "OEM and MSP view of assigned tickets", to: "/remediation/portal", icon: "building", keys: "oem msp vendor" },
  { group: "Pages", label: "SBOM", to: "/assets/sbom", icon: "package", keys: "software bill of materials components" },
  { group: "Pages", label: "Smart classes", to: "/assets/smart-classes", icon: "layers" },
  { group: "Pages", label: "Alert rules", to: "/alerts/rules", icon: "bolt" },
  { group: "Settings", label: "Risk configuration", to: "/configure/risk", icon: "sliders", keys: "scoring threshold kev" },
  { group: "Settings", label: "Node types", to: "/configure/node-types", icon: "cpu", keys: "node type mapping" },
  { group: "Settings", label: "Node types & criticality", to: "/configure/node-types", icon: "target" },
  { group: "Settings", label: "Jira status mapping", to: "/configure/jira", icon: "flow" },
  { group: "Settings", label: "Org units and alert workflows", to: "/configure/ownership", icon: "users", keys: "owners" },
  { group: "Settings", label: "Users and access", to: "/configure/users", icon: "user", keys: "roles permissions" },
  { group: "Settings", label: "SLA policies", to: "/configure/sla", icon: "clock" },
  { group: "Settings", label: "Notifications", to: "/configure/notifications", icon: "bell" },
  { group: "Settings", label: "SOP rules", to: "/configure/sop-rules", icon: "list" },
  { group: "Settings", label: "Unification rules", to: "/configure/unified-rules", icon: "git", keys: "dedupe dedup" },
  { group: "Settings", label: "Ticket template fields", to: "/configure/template-fields", icon: "columns" },
  { group: "Settings", label: "Contacts", to: "/configure/contacts", icon: "mail" },
  { group: "Settings", label: "Contact types", to: "/configure/contact-types", icon: "users" },
  { group: "Settings", label: "Email templates", to: "/configure/email-templates", icon: "mail" },
  { group: "Pages", label: "Get started", to: "/onboarding", icon: "rocket", keys: "onboarding setup" },
];
const PAGES: Hit[] = [
  ...RAIL.filter((r) => !EXTRA.some((e) => e.to === r.to)).map((r) => ({ group: "Pages", label: r.label, to: r.to, icon: r.icon })),
  ...EXTRA,
];
const SUGGESTED = ["/vulnerabilities", "/vulnerabilities?tab=trends", "/remediation", "/assets", "/inventory", "/easm", "/attack-surface", "/remediation/portal", "/configure/risk", "/configure/node-types", "/insights", "/lobs"];

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [hl, setHl] = useState(0);
  const nav = useNavigate();
  const resRef = useRef<HTMLDivElement>(null);
  useOverlayLayer(open, onClose, "palette");
  useEffect(() => { if (open) { setQ(""); setHl(0); } }, [open]);
  const hits = useMemo<Hit[]>(() => {
    const s = q.trim().toLowerCase();
    if (!s) return SUGGESTED.map((to) => PAGES.find((p) => p.to === to)).filter((h): h is Hit => !!h).map((h) => ({ ...h, group: "Jump to" }));
    const out: Hit[] = PAGES.filter((p) => `${p.label} ${p.sub ?? ""} ${p.keys ?? ""} ${p.group}`.toLowerCase().includes(s));
    for (const v of vulnsSlice.get()) if (out.length < 60 && (v.cve.toLowerCase().includes(s) || v.title.toLowerCase().includes(s))) out.push({ group: "Vulnerabilities", label: v.cve, sub: v.title, to: `/vulnerabilities/${v.id}`, icon: "alert" });
    for (const a of assetsSlice.get()) if (out.length < 80 && (a.displayName.toLowerCase().includes(s) || a.ip?.includes(s))) out.push({ group: "Assets", label: a.displayName, sub: `${a.class} · ${a.lob}`, to: `/assets?id=${a.id}`, icon: a.class === "UnifiedIdentity" ? "user" : "server" });
    for (const c of casesSlice.get()) if (out.length < 90 && (c.title.toLowerCase().includes(s) || c.id.toLowerCase().includes(s))) out.push({ group: "Cases", label: c.title, sub: c.id, to: `/remediation/cases/${c.id}`, icon: "checkCircle" });
    for (const t of ticketsSlice.get()) if (out.length < 100 && (t.title.toLowerCase().includes(s) || t.id.toLowerCase().includes(s))) out.push({ group: "Tickets", label: t.id, sub: t.title, to: `/remediation/tickets/${t.id}`, icon: "ticket" });
    return out.slice(0, 100);
  }, [q]);
  useEffect(() => {
    resRef.current?.querySelector<HTMLElement>(`[data-i="${hl}"]`)?.scrollIntoView({ block: "nearest" });
  }, [hl]);
  if (!open) return null;
  const go = (h: Hit) => { nav(h.to); onClose(); };
  let lastGroup = "";
  return createPortal(
    <>
      <div className="palette-backdrop" onClick={onClose} />
      <div className="palette" role="dialog" aria-modal="true" aria-label="Search">
        <div style={{ position: "relative", flex: "none" }}>
          <Icon name="search" size={18} style={{ position: "absolute", left: 16, top: 18, color: "var(--ink-4)" }} />
          <input autoFocus placeholder="Search CVEs, assets, cases, tickets and pages…" value={q} aria-label="Search"
            onChange={(e) => { setQ(e.target.value); setHl(0); }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setHl((h) => Math.min(hits.length - 1, h + 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setHl((h) => Math.max(0, h - 1)); }
              if (e.key === "Enter" && hits[hl]) go(hits[hl]);
            }} />
        </div>
        <div className="res" ref={resRef} role="listbox">
          {hits.map((h, i) => {
            const head = h.group !== lastGroup ? (lastGroup = h.group) : null;
            return (
              <div key={h.group + h.to + i}>
                {head && <div className="subnav-group">{head}</div>}
                <button data-i={i} role="option" aria-selected={i === hl} className={`menu-item ${i === hl ? "hl" : ""}`} onMouseMove={() => i !== hl && setHl(i)} onClick={() => go(h)}>
                  <Icon name={h.icon} size={16} />
                  <span className="lbl" title={h.label}>{h.label}</span>
                  {h.sub && <span className="muted ellipsis small grow" title={h.sub}>{h.sub}</span>}
                  {i === hl && <Icon name="arrowRight" size={14} style={{ marginLeft: "auto" }} />}
                </button>
              </div>
            );
          })}
          {hits.length === 0 && <div className="empty">No matches for “{q}”</div>}
        </div>
        <div className="palette-foot">
          <span><span className="kbd">↑</span> <span className="kbd">↓</span> to move</span>
          <span><span className="kbd">Enter</span> to open</span>
          <span><span className="kbd">Esc</span> to close</span>
        </div>
      </div>
    </>,
    document.body
  );
}
