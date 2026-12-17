/**
 * App frame: icon rail, optional secondary nav, top bar and the routed page.
 * Also hosts the global overlays: command palette, Ask AI, notifications and the tour.
 */
import { useCallback, useEffect, useRef, useState, type FocusEvent, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { Icon, Mark } from "../ui/icons";
import { Avatar, EmptyState, Popover, TopbarProvider, cx, setNavigator, pathToHash, hashToPath, useLocalState, useToast } from "../ui/kit";
import { notificationsSlice, sessionSlice, ago, PEOPLE, type Role } from "../data/core";
import { isLiveMode, resetAll } from "../data/store";
import { partnerOrgs } from "../data/partners";
import type { Area } from "./area";
import { CommandPalette } from "./CommandPalette";
import { AskAI } from "./AskAI";
import { Tour, startTour } from "./Tour";
import { onboardingSlice } from "./onboarding";
import { LiveRouteBanner, useLiveSession } from "../live/ui";
import { loadAll } from "../live/sync";
import { ImportIndicator } from "../live/ImportIndicator";
import { PrioritizeIndicator } from "../live/PrioritizeIndicator";
import { JobsIndicator } from "../live/JobsUI";
import { TopLoadingBar } from "./LoadingBar";

import { RAIL, type RailItem } from "./rail";
export { RAIL };

export function isActive(item: RailItem, path: string) {
  return item.match.some((m) => (m === "/" ? path === "/" : path === m || path.startsWith(m + "/")));
}

/** Rail tooltips render outside the (scrollable) rail so they are never clipped. */
function useRailTip() {
  const [tip, setTip] = useState<{ label: string; top: number; left: number } | null>(null);
  const show = useCallback((label: string) => (e: ReactMouseEvent<HTMLElement> | FocusEvent<HTMLElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    setTip({ label, top: r.top + r.height / 2, left: r.right + 10 });
  }, []);
  const hide = useCallback(() => setTip(null), []);
  const props = (label: string) => ({ onMouseEnter: show(label), onFocus: show(label), onMouseLeave: hide, onBlur: hide, onMouseDown: hide });
  const node = tip ? <div className="rail-tip" role="tooltip" style={{ top: tip.top, left: tip.left }}>{tip.label}</div> : null;
  return { props, node, hide };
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
  const [subOpen, setSubOpen] = useState(false);
  const [mode, setMode] = useLocalState<"light" | "dark">("mode", "light");
  const notes = notificationsSlice.use();
  const session = sessionSlice.use();
  const onboarding = onboardingSlice.use();
  const unread = notes.filter((n) => !n.read).length;
  const contentRef = useRef<HTMLDivElement>(null);
  const tip = useRailTip();

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.mode = mode;
    root.style.colorScheme = mode;
  }, [mode]);
  useEffect(() => { contentRef.current?.scrollTo({ top: 0 }); setSubOpen(false); }, [loc.pathname]);
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      if (e.key === "Escape" && subOpen) setSubOpen(false);
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [subOpen]);
  useEffect(() => {
    const open = () => setAi(true);
    window.addEventListener("open-ask-ai", open);
    return () => window.removeEventListener("open-ask-ai", open);
  }, []);

  const area = areas.find((a) => a.Subnav && a.subnavPrefixes?.some((p) => loc.pathname === p || loc.pathname.startsWith(p + "/")));
  const Sub = area?.Subnav;
  const liveSession = useLiveSession();
  const me = session.userName || (isLiveMode() ? session.userEmail || "Signed in" : PEOPLE.find((p) => p[1] === session.userEmail)?.[0] || "Tapasvi Arora");
  const doneSteps = onboarding.steps.filter((s) => s.done).length;
  const roleLabel = (r: Role) => (r === "oem" ? "OEM partner" : r === "msp" ? "MSP partner" : r[0].toUpperCase() + r.slice(1));

  return (
    <div className={cx("shell", subOpen && "sub-open")}>
      <HashSync />
      <aside className="rail" aria-label="Main" onScroll={tip.hide}>
        <NavLink to="/" className="mark" aria-label="TelecomSec home" {...tip.props("TelecomSec home")}><Mark size={26} /></NavLink>
        {RAIL.map((it) => {
          const on = isActive(it, loc.pathname);
          return (
            <NavLink key={it.to} to={it.to} className={() => cx("rail-btn", on && "active")} aria-label={it.label} aria-current={on ? "page" : undefined} data-tour={it.tour} {...tip.props(it.label)}>
              <Icon name={it.icon} size={20} />
            </NavLink>
          );
        })}
        <div className="spacer" />
        {doneSteps < onboarding.steps.length && (
          <NavLink to="/onboarding" className={() => cx("rail-btn", loc.pathname === "/onboarding" && "active")} aria-label="Get started" {...tip.props(`Get started · ${doneSteps}/${onboarding.steps.length} done`)}>
            <Icon name="rocket" size={20} />
            <span className="dot" style={{ background: "var(--accent)" }}>{onboarding.steps.length - doneSteps}</span>
          </NavLink>
        )}
        <NavLink to="/configure" className={() => cx("rail-btn", loc.pathname.startsWith("/configure") && "active")} aria-label="Settings" data-tour="rail-settings" {...tip.props("Settings")}>
          <Icon name="settings" size={20} />
        </NavLink>
        <Popover placement="right" width={380} trigger={({ toggle, open }) => (
          <button className={cx("rail-btn", open && "active")} onClick={() => { tip.hide(); toggle(); }} aria-label={`Notifications${unread ? `, ${unread} unread` : ""}`} aria-expanded={open} {...tip.props("Notifications")}>
            <Icon name="bell" size={20} />{unread > 0 && <span className="dot">{unread > 99 ? "99+" : unread}</span>}
          </button>
        )}>
          {(close) => (
            <div className="col" style={{ gap: 2 }}>
              <div className="panel-head">
                <span className="strong grow">Notifications</span>
                {unread > 0 && <span className="badge tone-crit">{unread} new</span>}
                <button className="link small" disabled={unread === 0} style={unread === 0 ? { color: "var(--ink-4)", cursor: "default" } : undefined}
                  onClick={() => notificationsSlice.set((l) => l.map((n) => ({ ...n, read: true })))}>Mark all read</button>
              </div>
              {notes.length === 0 && <EmptyState icon="bell" title="You're all caught up" body="Alerts that match your rules show up here." />}
              {notes.map((n) => (
                <button key={n.id} className={cx("menu-item notif-item", !n.read && "unread")} onClick={() => { notificationsSlice.set((l) => l.map((x) => (x.id === n.id ? { ...x, read: true } : x))); if (n.link) nav(n.link); close(); }}>
                  <span className="status-dot" style={{ marginTop: 6, background: n.read ? "var(--line-2)" : n.tone === "crit" ? "var(--crit)" : n.tone === "high" ? "var(--high)" : n.tone === "low" ? "var(--low)" : "var(--info)" }} />
                  <span className="grow">
                    <div className="nt">{n.title}</div>
                    <div className="nb">{n.body}</div>
                    <div className="faint xs" style={{ marginTop: 2 }}>{ago(n.at)}</div>
                  </span>
                </button>
              ))}
              <div className="menu-sep" />
              <button className="menu-item" onClick={() => { close(); nav("/alerts"); }}><Icon name="bell" size={16} /> <span className="grow">Open alerts</span><Icon name="chevronRight" size={14} /></button>
            </div>
          )}
        </Popover>
        <Popover placement="right" width={280} trigger={({ toggle, open }) => (
          <button className={cx("rail-btn", open && "active")} onClick={() => { tip.hide(); toggle(); }} aria-label={liveSession ? `Account: ${me}, ${roleLabel(session.viewAs)}, ${session.lobScope?.length ? `LOB scope ${session.lobScope.join(", ")}` : "all lines of business"}` : "Account"} aria-expanded={open} {...tip.props(liveSession ? `${me} · ${roleLabel(session.viewAs)}` : me)}><Avatar name={me} size="sm" /></button>
        )}>
          {(close) => (
            <div className="col" style={{ gap: 0 }}>
              <div className="row" style={{ padding: 10 }}>
                <Avatar name={me} />
                <div className="grow"><div className="strong ellipsis">{me}</div><div className="muted small ellipsis" title={session.userEmail}>{session.userEmail}</div></div>
              </div>
              <div className="menu-sep" />
              {liveSession && (
                <div className="col" style={{ gap: 4, padding: "6px 10px 8px" }}>
                  <div className="row" style={{ gap: 6 }}><span className="badge tone-accent">{roleLabel(session.viewAs)}</span>{liveSession.user?.auth_source === "ldap" && <span className="badge tone-neutral">Active Directory</span>}</div>
                  <div className="faint xs">{session.lobScope?.length ? `LOB scope: ${session.lobScope.join(", ")}` : "All lines of business"}</div>
                </div>
              )}
              {liveSession && (
                <>
                  <button className="menu-item" onClick={() => { close(); void loadAll(); toast("Reloading from the backend", "refresh"); }}><Icon name="refresh" size={16} /> <span className="grow">Reload data</span></button>
                  <button className="menu-item" onClick={() => { close(); liveSession.signOut(); }}><Icon name="logout" size={16} /> <span className="grow">Sign out</span></button>
                  <div className="menu-sep" />
                </>
              )}
              {!liveSession && <div className="subnav-group" style={{ paddingTop: 6 }}>View as</div>}
              {!liveSession && (["admin", "analyst", "viewer", "oem", "msp"] as Role[]).map((r) => (
                <button key={r} className="menu-item" aria-pressed={session.viewAs === r} onClick={() => {
                  sessionSlice.set((s) => ({ ...s, viewAs: r, organization: r === "oem" || r === "msp" ? (isLiveMode() ? partnerOrgs()[0] : r === "oem" ? "Ericsson (OEM)" : "Accenture (MSP)") : undefined }));
                  close();
                  if (r === "oem" || r === "msp") nav("/remediation/portal");
                  toast(`Viewing as ${roleLabel(r)}`);
                }}>
                  <span className="grow">{roleLabel(r)}</span>
                  {session.viewAs === r && <Icon name="check" size={14} />}
                </button>
              ))}
              <div className="menu-sep" />
              <button className="menu-item" onClick={() => { setMode(mode === "light" ? "dark" : "light"); close(); }}><Icon name={mode === "light" ? "moon" : "sun"} size={16} /> <span className="grow">{mode === "light" ? "Dark mode" : "Light mode"}</span></button>
              <button className="menu-item" onClick={() => { close(); nav("/vulnerabilities"); setTimeout(() => startTour(), 400); }}><Icon name="play" size={16} /> <span className="grow">Take the product tour</span></button>
              <button className="menu-item" onClick={() => { close(); setPalette(true); }}><Icon name="search" size={16} /> <span className="grow">Search everything</span><span className="kbd">⌘K</span></button>
              {!liveSession && <div className="menu-sep" />}
              {!liveSession && <button className="menu-item danger" onClick={() => { resetAll(); close(); toast("Demo data reset"); }}><Icon name="reset" size={16} /> <span className="grow">Reset demo data</span></button>}
            </div>
          )}
        </Popover>
      </aside>
      {tip.node}
      {Sub && <Sub />}
      {Sub && <div className="subnav-scrim" onClick={() => setSubOpen(false)} />}
      <div className="main">
        <header className="topbar">
          <TopLoadingBar />
          {Sub && (
            <button className="icon-btn subnav-toggle" onClick={() => setSubOpen((o) => !o)} aria-label={subOpen ? "Hide section menu" : "Show section menu"} aria-expanded={subOpen} title="Section menu">
              <Icon name={subOpen ? "chevronsLeft" : "list"} size={18} />
            </button>
          )}
          <div ref={setTopbar} className="row topbar-host" style={{ gap: 12 }} />
          <ImportIndicator />
          <JobsIndicator />
          <PrioritizeIndicator />
          <button className="btn sm pill topbar-search" onClick={() => setPalette(true)} title="Search (⌘K)" aria-label="Search" style={{ color: "var(--ink-3)" }}>
            <Icon name="search" size={14} /> <span className="lbl">Search</span> <span className="kbd">⌘K</span>
          </button>
          <button className="btn sm pill ask-ai" onClick={() => setAi(true)} data-tour="ask-ai"><Icon name="sparkle" size={14} /> Ask AI</button>
        </header>
        <TopbarProvider value={topbar}>
          <div className="content" ref={contentRef}><LiveRouteBanner />{children}</div>
        </TopbarProvider>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
      <AskAI open={ai} onClose={() => setAi(false)} />
      <Tour />
    </div>
  );
}
