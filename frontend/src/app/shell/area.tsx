/**
 * Contract between the shell and each feature area.
 *
 * An area exports `routes` (a fragment of <Route> elements, paths absolute) and optionally a
 * `Subnav` component for the secondary panel, shown when the location starts with `prefix`.
 */
import type { ReactElement } from "react";
import { NavLink } from "react-router-dom";
import { Icon } from "../ui/icons";
import { cx } from "../ui/kit";

export interface Area {
  id: string;
  routes: ReactElement;
  /** Path prefixes that show this area's Subnav (e.g. ["/assets"]). */
  subnavPrefixes?: string[];
  Subnav?: () => ReactElement | null;
}

export interface SubnavItem { label: string; to: string; icon?: string; count?: number | string; end?: boolean }
export interface SubnavGroup { label?: string; items: SubnavItem[] }

/** Standard secondary navigation panel (the "Assets / UnifiedDevice / …" column). */
export function SubnavPanel({ title, groups, headerAction }: { title: string; groups: SubnavGroup[]; headerAction?: ReactElement }) {
  return (
    <nav className="subnav" aria-label={title}>
      <div className="subnav-head"><span className="grow" title={title}>{title}</span>{headerAction}</div>
      <div className="subnav-body">
        {groups.map((g, i) => (
          <div key={i} className="col" style={{ gap: 2 }}>
            {g.label && <div className="subnav-group">{g.label}</div>}
            {g.items.map((it) => (
              <NavLink key={it.to} to={it.to} end={it.end ?? true} title={it.label} className={({ isActive }) => cx("subnav-link", isActive && "active")}>
                {it.icon && <Icon name={it.icon} size={16} />}
                <span className="ellipsis">{it.label}</span>
                {it.count !== undefined && <span className="count">{it.count}</span>}
              </NavLink>
            ))}
          </div>
        ))}
      </div>
    </nav>
  );
}
