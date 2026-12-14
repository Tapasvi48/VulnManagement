import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ConsoleDrawer } from "../uvm/ConsoleDrawer";
import { Icon, type IconName } from "../uvm/Icon";
import {
  getSystemNotifications,
  type SystemNotification,
  type SystemNotifications,
} from "../../api/client";

/**
 * What the pipeline is doing, and what is wrong with it.
 *
 * The rail's bell used to open a menu that said "No notifications" unconditionally — the
 * platform had no way to tell anyone that a run had failed, that the model was unreachable,
 * or that a feed was being skipped for want of an API key. Those failures are quiet by
 * design: prioritization degrades to a heuristic rather than stopping, so a broken model
 * produces a run that *looks* successful and contains no AI judgment at all.
 *
 * Everything shown is derived server-side from live state (GET /api/system/notifications),
 * so an item disappears the moment the condition behind it is fixed — there is no queue to
 * mark read and nothing can go stale.
 */

const LEVEL: Record<
  SystemNotification["level"],
  { icon: IconName; tone: string; tag: string; label: string }
> = {
  error: { icon: "alertc", tone: "#e5644e", tag: "t-warn", label: "Error" },
  warning: { icon: "shield", tone: "#facc15", tag: "t-warn", label: "Warning" },
  info: { icon: "spark", tone: "#93c5fd", tag: "t-info", label: "In progress" },
  success: { icon: "check", tone: "#5fae86", tag: "t-ok", label: "Done" },
};

const SOURCE_LABEL: Record<SystemNotification["source"], string> = {
  ranking: "Prioritization",
  model: "AI model",
  feeds: "Exploit feeds",
  email: "Email",
  imports: "Imports",
};

function when(at: string | null): string {
  if (!at) return "";
  const secs = Math.round((Date.now() - new Date(at).getTime()) / 1000);
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

/**
 * Dismissals, keyed by item id AND the timestamp of the event behind it.
 *
 * The feed is derived from live state, so there is no server-side "read" flag to set and
 * nothing to mark. Dismissing therefore has to mean "I have seen THIS occurrence" rather
 * than "hide this id forever" — otherwise clearing a failed run would also hide the next
 * one. Because the key carries `at`, a condition that recurs arrives with a new timestamp
 * and comes back on its own. Standing conditions with no timestamp (a missing API key) stay
 * hidden until the condition is actually fixed, at which point the item stops being
 * generated at all.
 */
const DISMISS_KEY = "vp.notifications.dismissed";

function keyOf(item: SystemNotification): string {
  return `${item.id}@${item.at ?? "standing"}`;
}

function readDismissed(): string[] {
  try {
    const raw = window.localStorage.getItem(DISMISS_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? (parsed as string[]) : [];
  } catch {
    return [];
  }
}

function NotificationRow({
  item,
  onNavigate,
  onDismiss,
}: {
  item: SystemNotification;
  onNavigate: (path: string) => void;
  onDismiss: () => void;
}) {
  const level = LEVEL[item.level];
  return (
    <article
      className="panel"
      style={{ padding: 14, borderLeft: `2px solid ${level.tone}` }}
      aria-label={`${level.label}: ${item.title}`}
    >
      <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
        <span
          className="ic"
          style={{
            width: 26,
            height: 26,
            borderRadius: 7,
            display: "grid",
            placeItems: "center",
            flex: "none",
            background: `${level.tone}22`,
            color: level.tone,
          }}
        >
          <Icon name={level.icon} size={14} strokeWidth={1.9} />
        </span>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <b style={{ fontSize: 13.5, fontWeight: 600 }}>{item.title}</b>
            <span className="chip chip-out">{SOURCE_LABEL[item.source]}</span>
            <span
              style={{
                marginLeft: "auto",
                display: "flex",
                alignItems: "center",
                gap: 6,
                flexShrink: 0,
              }}
            >
              {item.at && (
                <span className="muted" style={{ fontSize: 12 }}>
                  {when(item.at)}
                </span>
              )}
              {/* An in-flight job has nothing to acknowledge — it is not a message, it is a
                  progress readout, and it disappears when the run ends. */}
              {item.progress === null && (
                <button
                  className="dclose"
                  aria-label={`Dismiss: ${item.title}`}
                  title="Dismiss"
                  onClick={onDismiss}
                  style={{ background: "none", border: 0, cursor: "pointer" }}
                >
                  <Icon name="x" size={14} strokeWidth={1.9} />
                </button>
              )}
            </span>
          </div>

          {item.progress !== null && (
            <div
              className="rrow"
              style={{ gridTemplateColumns: "1fr auto", margin: "10px 0 2px", gap: 10 }}
            >
              {/* Width is set, never transitioned. Animating width is a layout property and
                  thrashes; the usual scaleX swap is wrong for this mark, because the fill
                  carries a 3px radius on a 5px-tall bar to give it a rounded data-end and
                  scaling would stretch that cap into an ellipse. Every other bar in the app
                  (PrioritizationCoverage, the dashboard meters) steps the same way, and at a
                  3s poll interval there is nothing for a 400ms tween to smooth anyway. */}
              <span className="bar">
                <i
                  style={{
                    width: `${Math.round(item.progress * 100)}%`,
                    background: level.tone,
                  }}
                />
              </span>
              <b style={{ fontSize: 12.5, whiteSpace: "nowrap", fontVariantNumeric: "tabular-nums" }}>
                {item.progress_label}
              </b>
            </div>
          )}

          {item.detail && (
            <p className="hint" style={{ marginTop: 6 }}>
              {item.detail}
            </p>
          )}

          {item.action_path && (
            <button
              className="linkish"
              style={{ background: "none", border: 0, padding: 0, cursor: "pointer" }}
              onClick={() => onNavigate(item.action_path as string)}
            >
              {item.action_label ?? "Open"}
            </button>
          )}
        </div>
      </div>
    </article>
  );
}

/** The rail bell plus the drawer it opens. Owns its own open state. */
export function NotificationCenter() {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);

  const query = useQuery({
    queryKey: ["system-notifications"],
    queryFn: getSystemNotifications,
    // 3s while a run is in flight so the progress bar actually moves; 30s otherwise. The
    // endpoint is a handful of key reads, but polling it every 3s forever is still waste.
    refetchInterval: (q) =>
      (q.state.data as SystemNotifications | undefined)?.running ? 3000 : 30000,
  });
  const data = (query.data ?? null) as SystemNotifications | null;
  const [dismissed, setDismissed] = useState<string[]>(readDismissed);

  useEffect(() => {
    try {
      window.localStorage.setItem(DISMISS_KEY, JSON.stringify(dismissed));
    } catch {
      /* private mode / quota — dismissals just stop persisting */
    }
  }, [dismissed]);

  const allItems = data?.items ?? [];
  const items = allItems.filter((i) => !dismissed.includes(keyOf(i)));
  const hiddenCount = allItems.length - items.length;

  // Counts follow what is actually on screen, so clearing an item clears the badge with it.
  const problems = items.filter((i) => i.level === "error" || i.level === "warning").length;
  const errorCount = items.filter((i) => i.level === "error").length;
  const running = data?.running ?? false;

  const dismiss = (item: SystemNotification) =>
    setDismissed((prev) => [...new Set([...prev, keyOf(item)])]);
  const clearAll = () =>
    setDismissed((prev) => [
      ...new Set([...prev, ...items.filter((i) => i.progress === null).map(keyOf)]),
    ]);

  // Open the panel by itself the first time a run fails, so a failure that happens while
  // nobody is looking at the bell is not silently absorbed by a badge.
  const announced = useRef<string | null>(null);
  useEffect(() => {
    const failure = items.find((i) => i.level === "error" && i.source === "ranking");
    if (failure && announced.current !== failure.at) {
      announced.current = failure.at;
      setOpen(true);
    }
  }, [items]);

  const go = (path: string) => {
    setOpen(false);
    navigate(path);
  };

  return (
    <>
      <button
        aria-label={
          problems > 0
            ? `Notifications, ${problems} need attention`
            : running
              ? "Notifications, a run is in progress"
              : "Notifications"
        }
        title="Notifications"
        onClick={() => setOpen(true)}
        style={{
          position: "relative",
          width: 38,
          height: 38,
          borderRadius: 8,
          display: "grid",
          placeItems: "center",
          background: "none",
          border: 0,
          cursor: "pointer",
          color: "var(--fg-3)",
        }}
      >
        <Icon name="bell" size={19} strokeWidth={1.7} />
        {(problems > 0 || running) && (
          <span
            aria-hidden
            style={{
              position: "absolute",
              top: 5,
              right: 5,
              minWidth: running && problems === 0 ? 7 : 14,
              height: running && problems === 0 ? 7 : 14,
              padding: running && problems === 0 ? 0 : "0 3px",
              borderRadius: 999,
              // A run in flight is activity, not a fault: it gets a quiet dot, and only a
              // real error or warning gets the counted red badge.
              background:
                errorCount > 0
                  ? "#dc2626"
                  : problems > 0
                    ? "#eab308"
                    : "#60a5fa",
              color: "#0a0b0d",
              fontSize: 9.5,
              fontWeight: 700,
              lineHeight: "14px",
              textAlign: "center",
              boxShadow: "0 0 0 2px var(--rail)",
            }}
          >
            {problems > 0 ? problems : ""}
          </span>
        )}
      </button>

      <ConsoleDrawer
        open={open}
        onClose={() => setOpen(false)}
        icon={<Icon name="bell" size={17} strokeWidth={1.9} />}
        iconClassName="amark"
        title="Pipeline activity"
        tabs={[]}
        chips={
          <>
            <span className={`tagline ${running ? "t-info" : "t-off"}`}>
              {running ? "run in progress" : "idle"}
            </span>
            {errorCount > 0 && (
              <span className="tagline t-warn">
                {errorCount} error{errorCount === 1 ? "" : "s"}
              </span>
            )}
            {problems - errorCount > 0 && (
              <span className="tagline t-warn">
                {problems - errorCount} warning{problems - errorCount === 1 ? "" : "s"}
              </span>
            )}
            {items.some((i) => i.progress === null) && (
              <button className="btn btn-ghost" style={{ marginLeft: "auto" }} onClick={clearAll}>
                Clear all
              </button>
            )}
          </>
        }
      >
        {query.isLoading && <div className="empty">Loading…</div>}
        {query.isError && (
          <div className="empty">
            Could not load pipeline status: {(query.error as Error).message}
          </div>
        )}
        {!query.isLoading && items.length === 0 && (
          <div className="empty">
            {hiddenCount > 0
              ? "All caught up. Anything still wrong will come back the next time it happens."
              : "Nothing to report — the model is reachable, every feed has what it needs, and no run has failed."}
          </div>
        )}
        {items.map((item) => (
          <NotificationRow
            key={keyOf(item)}
            item={item}
            onNavigate={go}
            onDismiss={() => dismiss(item)}
          />
        ))}
        {hiddenCount > 0 && (
          <button
            className="linkish"
            style={{ background: "none", border: 0, cursor: "pointer", alignSelf: "flex-start" }}
            onClick={() => setDismissed([])}
          >
            Show {hiddenCount} dismissed
          </button>
        )}
      </ConsoleDrawer>
    </>
  );
}
