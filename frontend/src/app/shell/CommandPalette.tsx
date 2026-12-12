/** ⌘K palette: jump to any page, vulnerability, asset, case or ticket. */
import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { Icon } from "../ui/icons";
import { assetsSlice, casesSlice, ticketsSlice, vulnsSlice } from "../data/core";
import { RAIL } from "./rail";

interface Hit { group: string; label: string; sub?: string; to: string; icon: string }
const PAGES: Hit[] = [
  ...RAIL.map((r) => ({ group: "Pages", label: r.label, to: r.to, icon: r.icon })),
  { group: "Pages", label: "Tickets", to: "/remediation/tickets", icon: "ticket" },
  { group: "Pages", label: "Exceptions", to: "/remediation/exceptions", icon: "shield" },
  { group: "Pages", label: "SLA deadlines", to: "/remediation/deadlines", icon: "clock" },
  { group: "Pages", label: "Risk configuration", to: "/configure/risk", icon: "sliders" },
  { group: "Pages", label: "Jira status mapping", to: "/configure/jira", icon: "flow" },
  { group: "Pages", label: "Org units and alert workflows", to: "/configure/ownership", icon: "users" },
  { group: "Pages", label: "Users and access", to: "/configure/users", icon: "user" },
  { group: "Pages", label: "SBOM", to: "/assets/sbom", icon: "package" },
  { group: "Pages", label: "Get started", to: "/onboarding", icon: "rocket" },
];

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [hl, setHl] = useState(0);
  const nav = useNavigate();
  useEffect(() => { if (open) { setQ(""); setHl(0); } }, [open]);
  const hits = useMemo<Hit[]>(() => {
    const s = q.trim().toLowerCase();
    if (!s) return PAGES.slice(0, 12);
    const out: Hit[] = PAGES.filter((p) => p.label.toLowerCase().includes(s));
    for (const v of vulnsSlice.get()) if (out.length < 60 && (v.cve.toLowerCase().includes(s) || v.title.toLowerCase().includes(s))) out.push({ group: "Vulnerabilities", label: v.cve, sub: v.title, to: `/vulnerabilities/${v.id}`, icon: "alert" });
    for (const a of assetsSlice.get()) if (out.length < 80 && (a.displayName.toLowerCase().includes(s) || a.ip?.includes(s))) out.push({ group: "Assets", label: a.displayName, sub: `${a.class} · ${a.lob}`, to: `/assets?id=${a.id}`, icon: a.class === "UnifiedIdentity" ? "user" : "server" });
    for (const c of casesSlice.get()) if (c.title.toLowerCase().includes(s) || c.id.toLowerCase().includes(s)) out.push({ group: "Cases", label: c.title, sub: c.id, to: `/remediation/cases/${c.id}`, icon: "checkCircle" });
    for (const t of ticketsSlice.get()) if (t.title.toLowerCase().includes(s) || t.id.toLowerCase().includes(s)) out.push({ group: "Tickets", label: t.id, sub: t.title, to: `/remediation/tickets/${t.id}`, icon: "ticket" });
    return out.slice(0, 100);
  }, [q]);
  if (!open) return null;
  const go = (h: Hit) => { nav(h.to); onClose(); };
  let lastGroup = "";
  return createPortal(
    <>
      <div className="overlay" style={{ background: "rgba(15,15,20,.3)" }} onClick={onClose} />
      <div className="palette" role="dialog" aria-label="Search">
        <div style={{ position: "relative" }}>
          <Icon name="search" size={18} style={{ position: "absolute", left: 16, top: 18, color: "var(--ink-4)" }} />
          <input autoFocus placeholder="Search CVEs, assets, cases, tickets and pages…" value={q}
            onChange={(e) => { setQ(e.target.value); setHl(0); }}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              if (e.key === "ArrowDown") { e.preventDefault(); setHl((h) => Math.min(hits.length - 1, h + 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setHl((h) => Math.max(0, h - 1)); }
              if (e.key === "Enter" && hits[hl]) go(hits[hl]);
            }} />
        </div>
        <div className="res">
          {hits.map((h, i) => {
            const head = h.group !== lastGroup ? (lastGroup = h.group) : null;
            return (
              <div key={h.group + h.to + i}>
                {head && <div className="subnav-group">{head}</div>}
                <button className={`menu-item ${i === hl ? "hl" : ""}`} onMouseEnter={() => setHl(i)} onClick={() => go(h)}>
                  <Icon name={h.icon} size={16} />
                  <span className="strong" style={{ fontWeight: 500 }}>{h.label}</span>
                  {h.sub && <span className="muted ellipsis small grow">{h.sub}</span>}
                </button>
              </div>
            );
          })}
          {hits.length === 0 && <div className="empty">No matches for “{q}”</div>}
        </div>
      </div>
    </>,
    document.body
  );
}
