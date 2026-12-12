/**
 * App frame: icon rail, optional secondary nav, top bar and the routed page.
 * Also hosts the global overlays: command palette, Ask AI, notifications and the tour.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { Icon, Mark } from "../ui/icons";
import { Avatar, Popover, TopbarProvider, cx, setNavigator, pathToHash, hashToPath, useLocalState, useToast } from "../ui/kit";
import { notificationsSlice, sessionSlice, ago, PEOPLE, type Role } from "../data/core";
import { resetAll } from "../data/store";
import type { Area } from "./area";
import { CommandPalette } from "./CommandPalette";
import { AskAI } from "./AskAI";
import { Tour, startTour } from "./Tour";
import { onboardingSlice } from "./onboarding";

import { RAIL, type RailItem } from "./rail";
export { RAIL };

function isActive(item: RailItem, path: string) {
  return item.match.some((m) => (m === "/" ? path === "/" : path === m || path.startsWith(m + "/")));
}

/** Keeps the in-memory router and the page's #hash in step, so views can be bookmarked. */
function HashSync() {
  const loc = useLocation();
  const nav = useNavigate();
  useEffect(() => { setNavigator((to) => nav(to)); }, [nav]);
  useEffect(() => {
    const h = pathToHash(loc.pathname + loc.search);
    if (window.location.hash.replace(/^#/, "") !== h) {
      try { window.history.pushState(null, "", h ? "#" + h : window.location.pathname); } catch { /* sandboxed */ }
    }
  }, [loc.pathname, loc.search]);
  useEffect(() => {
    const on = () => { const p = hashToPath(window.location.hash); if (p !== loc.pathname + loc.search) nav(p); };
    window.addEventListener("hashchange", on);
    window.addEventListener("popstate", on);
    return () => { window.removeEventListener("hashchange", on); window.removeEventListener("popstate", on); };
  }, [nav, loc.pathname, loc.search]);
  return null;
}

export function Shell({ areas, children }: { areas: Area[]; children: ReactNode }) {
  const loc = useLocation();
  const nav = useNavigate();
  const toast = useToast();
  const [topbar, setTopbar] = useState<HTMLElement | null>(null);
  const [palette, setPalette] = useState(false);
  const [ai, setAi] = useState(false);
  const [mode, setMode] = useLocalState<"light" | "dark">("mode", "light");
  const notes = notificationsSlice.use();
  const session = sessionSlice.use();
  const onboarding = onboardingSlice.use();
  const unread = notes.filter((n) => !n.read).length;
  const contentRef = useRef<HTMLDivElement>(null);

  useEffect(() => { document.documentElement.dataset.mode = mode; }, [mode]);
  useEffect(() => { contentRef.current?.scrollTo({ top: 0 }); }, [loc.pathname]);
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);
  useEffect(() => {
    const open = () => setAi(true);
    window.addEventListener("open-ask-ai", open);
    return () => window.removeEventListener("open-ask-ai", open);
  }, []);

  const area = areas.find((a) => a.Subnav && a.subnavPrefixes?.some((p) => loc.pathname === p || loc.pathname.startsWith(p + "/")));
  const Sub = area?.Subnav;
  const me = PEOPLE.find((p) => p[1] === session.userEmail)?.[0] ?? "Tapasvi Arora";
  const doneSteps = onboarding.steps.filter((s) => s.done).length;

  return (
    <div className="shell">
      <HashSync />
      <aside className="rail" aria-label="Main">
        <NavLink to="/" className="mark" aria-label="TelecomSec home"><Mark size={26} /></NavLink>
        {RAIL.map((it) => (
          <NavLink key={it.to} to={it.to} className={cx("rail-btn", isActive(it, loc.pathname) && "active")} aria-label={it.label} data-tour={it.tour}>
            <Icon name={it.icon} size={20} />
            <span className="tip">{it.label}</span>
          </NavLink>
        ))}
        <div className="spacer" />
        {doneSteps < onboarding.steps.length && (
          <NavLink to="/onboarding" className={cx("rail-btn", loc.pathname === "/onboarding" && "active")} aria-label="Get started">
            <Icon name="rocket" size={20} />
            <span className="dot" style={{ background: "var(--accent)" }}>{onboarding.steps.length - doneSteps}</span>
            <span className="tip">Get started · {doneSteps}/{onboarding.steps.length}</span>
          </NavLink>
        )}
        <NavLink to="/configure" className={cx("rail-btn", loc.pathname.startsWith("/configure") && "active")} aria-label="Settings" data-tour="rail-settings">
          <Icon name="settings" size={20} /><span className="tip">Settings</span>
        </NavLink>
        <Popover align="left" width={360} trigger={({ toggle }) => (
          <button className="rail-btn" onClick={toggle} aria-label="Notifications">
            <Icon name="bell" size={20} />{unread > 0 && <span className="dot">{unread}</span>}
            <span className="tip">Notifications</span>
          </button>
        )}>
          {(close) => (
            <div style={{ position: "fixed", left: 64, bottom: 60, width: 360, background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 14, boxShadow: "var(--shadow-lg)", padding: 6, zIndex: 80 }}>
              <div className="row" style={{ padding: "8px 10px" }}>
                <span className="strong grow">Notifications</span>
                <button className="link small" onClick={() => notificationsSlice.set((l) => l.map((n) => ({ ...n, read: true })))}>Mark all read</button>
              </div>
              {notes.map((n) => (
                <button key={n.id} className="menu-item" style={{ alignItems: "flex-start" }} onClick={() => { notificationsSlice.set((l) => l.map((x) => (x.id === n.id ? { ...x, read: true } : x))); if (n.link) nav(n.link); close(); }}>
                  <span className="status-dot" style={{ marginTop: 6, background: n.read ? "transparent" : n.tone === "crit" ? "var(--crit)" : n.tone === "high" ? "var(--high)" : n.tone === "low" ? "var(--low)" : "var(--info)" }} />
                  <span className="grow">
                    <div className="strong" style={{ fontSize: 13 }}>{n.title}</div>
                    <div className="muted small">{n.body}</div>
                    <div className="faint xs">{ago(n.at)}</div>
                  </span>
                </button>
              ))}
            </div>
          )}
        </Popover>
        <Popover align="left" width={260} trigger={({ toggle }) => (
          <button className="rail-btn" onClick={toggle} aria-label="Account"><Avatar name={me} size="sm" /></button>
        )}>
          {(close) => (
            <div style={{ position: "fixed", left: 64, bottom: 12, width: 270, background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 14, boxShadow: "var(--shadow-lg)", padding: 6, zIndex: 80 }}>
              <div className="row" style={{ padding: 10 }}>
                <Avatar name={me} />
                <div className="grow"><div className="strong">{me}</div><div className="muted small">{session.userEmail}</div></div>
              </div>
              <div className="menu-sep" />
              <div className="subnav-group" style={{ paddingTop: 6 }}>View as</div>
              {(["admin", "analyst", "viewer", "oem", "msp"] as Role[]).map((r) => (
                <button key={r} className="menu-item" onClick={() => {
                  sessionSlice.set((s) => ({ ...s, viewAs: r, organization: r === "oem" ? "Ericsson (OEM)" : r === "msp" ? "Accenture (MSP)" : undefined }));
                  close();
                  if (r === "oem" || r === "msp") nav("/remediation/portal");
                  toast(`Viewing as ${r === "oem" ? "OEM partner" : r === "msp" ? "MSP partner" : r}`);
                }}>
                  <span className="grow" style={{ textTransform: "capitalize" }}>{r === "oem" ? "OEM partner" : r === "msp" ? "MSP partner" : r}</span>
                  {session.viewAs === r && <Icon name="check" size={14} />}
                </button>
              ))}
              <div className="menu-sep" />
              <button className="menu-item" onClick={() => { setMode(mode === "light" ? "dark" : "light"); close(); }}><Icon name={mode === "light" ? "moon" : "sun"} size={16} /> {mode === "light" ? "Dark mode" : "Light mode"}</button>
              <button className="menu-item" onClick={() => { close(); nav("/vulnerabilities"); setTimeout(() => startTour(), 400); }}><Icon name="play" size={16} /> Take the product tour</button>
              <button className="menu-item" onClick={() => { close(); setPalette(true); }}><Icon name="search" size={16} /> Search everything <span className="spacer" /><span className="kbd">⌘K</span></button>
              <div className="menu-sep" />
              <button className="menu-item danger" onClick={() => { resetAll(); close(); toast("Demo data reset"); }}><Icon name="reset" size={16} /> Reset demo data</button>
            </div>
          )}
        </Popover>
      </aside>
      {Sub && <Sub />}
      <div className="main">
        <header className="topbar">
          <div ref={setTopbar} className="row grow" style={{ gap: 12, minWidth: 0 }} />
          <button className="btn sm pill" onClick={() => setPalette(true)} title="Search (⌘K)" style={{ color: "var(--ink-3)" }}>
            <Icon name="search" size={14} /> Search <span className="kbd">⌘K</span>
          </button>
          <button className="btn sm pill ask-ai" onClick={() => setAi(true)} data-tour="ask-ai"><Icon name="sparkle" size={14} /> Ask AI</button>
        </header>
        <TopbarProvider value={topbar}>
          <div className="content" ref={contentRef}>{children}</div>
        </TopbarProvider>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
      <AskAI open={ai} onClose={() => setAi(false)} />
      <Tour />
    </div>
  );
}
