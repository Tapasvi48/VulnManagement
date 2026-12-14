"""Remediation cases opened by hand (see app/models/remediation_case.py).

How a case comes to be:
  * from selected vulnerabilities (the vulnerability list's bulk bar);
  * from CVE ids + a product (a brand-new PHP CVE no scan has found yet): the CVEs go on the
    case's watch list, and vulnerabilities that already carry them (on that product / LOB) are
    linked at once;
  * from an advisory: its title, vendor / product and CVEs, and the vulnerabilities the
    advisory is already linked to.

Watched CVEs: after every ingestion link_watched() looks for vulnerabilities carrying a watched
CVE on the case's product and LOB, links them (added_by "watch") and writes a case event. A
case with no LOB watches every LOB; one with no product matches on the CVE alone.
"""

from __future__ import annotations

import re
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import String, cast, func, text
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session

from app.advisories import normalize as nz
from app.models.advisory import Advisory, AdvisoryVulnerability
from app.models.remediation_case import (
    CASE_CLOSURE_REASONS,
    CASE_PRIORITIES,
    CASE_STATUS_LABELS,
    CASE_STATUSES,
    RemediationCase,
    RemediationCaseAdvisory,
    RemediationCaseEvent,
    RemediationCaseTicket,
    RemediationCaseVulnerability,
)
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup

_RANK = {p: i for i, p in enumerate(CASE_PRIORITIES)}
CLOSED = ("resolved", "closed")


class CaseError(ValueError):
    """A request that cannot be done; the message is safe to show."""


def event(db: Session, case: RemediationCase, kind: str, detail: str, actor: str = "user") -> None:
    if actor == "user":
        from app.auth import actor_name

        actor = actor_name()
    db.add(RemediationCaseEvent(case_id=case.id, kind=kind, detail=detail[:2000], actor=(actor or "user")[:64]))


def parse_cves(values) -> list[str]:
    """CVE ids from a list or free text; raises CaseError naming the first invalid token."""
    if values is None:
        return []
    tokens = values if isinstance(values, (list, tuple)) else re.split(r"[\s,;]+", str(values))
    out: list[str] = []
    for token in tokens:
        token = str(token).strip()
        if not token:
            continue
        cve = nz.valid_cve(token)
        if cve is None:
            raise CaseError(f"{token[:40]} is not a CVE id (expected CVE-YYYY-NNNN)")
        if cve not in out:
            out.append(cve)
    if len(out) > 500:
        raise CaseError("At most 500 CVEs can be watched on one case")
    return out


def _cve_overlap(cves: list[str]):
    """vulnerability_group.cve_list && cves (the column is the generic ARRAY type)."""
    return VulnerabilityGroup.cve_list.op("&&")(cast(pg_array([str(c) for c in cves]), PG_ARRAY(String)))


def linked_groups(db: Session, case: RemediationCase) -> list[VulnerabilityGroup]:
    return (db.query(VulnerabilityGroup)
            .join(RemediationCaseVulnerability, RemediationCaseVulnerability.vulnerability_group_id == VulnerabilityGroup.id)
            .filter(RemediationCaseVulnerability.case_id == case.id).all())


def worst_priority(groups) -> str | None:
    buckets = [g.priority_bucket for g in groups if g.priority_bucket in _RANK]
    return min(buckets, key=_RANK.get) if buckets else None


def _product_matches(case: RemediationCase, group: VulnerabilityGroup) -> bool:
    if not case.product:
        return True
    want = nz.product_key(case.product, case.vendor)
    have = nz.product_key(group.software_product, group.oem_vendor) if group.software_product else None
    if want and have and want == have:
        return True
    name = (group.vulnerability_name or "").lower()
    return case.product.strip().lower() in name or bool(want and want.replace("_", " ") in name)


def _candidates(db: Session, case: RemediationCase, cves: list[str]) -> list[VulnerabilityGroup]:
    if not cves:
        return []
    q = db.query(VulnerabilityGroup).filter(_cve_overlap(cves))
    if case.lob:
        q = q.filter(VulnerabilityGroup.lob == case.lob)
    return [g for g in q.all() if _product_matches(case, g)]


def add_vulnerabilities(db: Session, case: RemediationCase, groups, added_by: str = "manual",
                        actor: str = "user", detail: str | None = None) -> int:
    have = {r[0] for r in db.query(RemediationCaseVulnerability.vulnerability_group_id)
            .filter(RemediationCaseVulnerability.case_id == case.id)}
    added = list({g.id: g for g in groups if g.id not in have}.values())
    for g in added:
        db.add(RemediationCaseVulnerability(case_id=case.id, vulnerability_group_id=g.id, added_by=added_by))
    if added:
        # Flush so a second call in the same transaction (picked + watched + advisory groups) sees them.
        db.flush()
    if added:
        n = len(added)
        event(db, case, "watch" if added_by == "watch" else "linked",
              detail or f"Added {n} vulnerabilit{'y' if n == 1 else 'ies'}", actor)
    return len(added)


def _next_number(db: Session) -> int:
    """Across every LOB (a scoped user's own max would collide); a transaction lock keeps two
    concurrent creations from taking the same number."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('remediation_case_number'))"))
    return int(db.execute(text("SELECT coalesce(max(number), 0) + 1 FROM remediation_case")).scalar())


def _default_due(db: Session, priority: str | None) -> date | None:
    if not priority:
        return None
    from app.remediation import deadlines

    days = deadlines.get_policy(db)["sla_days"].get(priority)
    return (datetime.now(timezone.utc) + timedelta(days=int(days))).date() if days else None


def create(db: Session, *, title: str = "", description: str | None = None, vulnerability_ids=None,
           cve_ids=None, advisory_id: uuid.UUID | None = None, vendor: str | None = None, product: str | None = None,
           lob: str | None = None, priority: str | None = None, owner: str | None = None,
           due_date: date | None = None) -> RemediationCase:
    """One of: vulnerability_ids, cve_ids (+ product), advisory_id - or a combination."""
    from app.auth import actor_name
    from app.db.lob_scope import active_scope, in_scope

    cves = parse_cves(cve_ids)
    groups: list[VulnerabilityGroup] = []
    if vulnerability_ids:
        wanted = {uuid.UUID(str(v)) for v in vulnerability_ids}
        groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(wanted)).all()
        if len(groups) != len(wanted):
            raise CaseError(f"{len(wanted) - len(groups)} vulnerability id(s) not found")
    advisory = None
    if advisory_id is not None:
        advisory = db.get(Advisory, advisory_id)
        if advisory is None:
            raise CaseError("Advisory not found")
        cves = cves + [c for c in advisory.cves or [] if c not in cves]
        if not vendor:
            vendor = advisory.vendor
        if not product:
            names = [p.get("product") for p in advisory.products or [] if p.get("product")]
            product = names[0] if len(set(names)) == 1 else None
        if not title:
            title = advisory.title
    if not (groups or cves or advisory):
        raise CaseError("Give the vulnerabilities, the CVE ids to watch, or an advisory")
    if priority is not None:
        priority = priority.strip().lower() or None
        if priority and priority not in _RANK:
            raise CaseError("priority must be critical, high, medium or low")
    lobs = {g.lob for g in groups if g.lob}
    lob = (lob or "").strip() or (lobs.pop() if len(lobs) == 1 else None)
    scope = active_scope()
    if not lob and scope is not None:
        # A LOB-scoped user's case stays in their LOB (one without a LOB spans the estate).
        if len(scope) != 1:
            raise CaseError("Choose the line of business for the case")
        lob = scope[0]
    if lob and not in_scope(lob):
        raise CaseError("You cannot open a case for that line of business")
    if not title.strip():
        title = groups[0].vulnerability_name if len(groups) == 1 else (
            f"{product or vendor or 'Watch'}: {', '.join(cves[:3])}" if cves else f"{len(groups)} vulnerabilities")
    case = RemediationCase(
        number=_next_number(db), title=title.strip()[:300], description=(description or "").strip() or None,
        status="open", lob=lob, owner=(owner or "").strip()[:255] or None, vendor=(vendor or "").strip()[:255] or None,
        product=(product or "").strip()[:255] or None, watch_cves=cves, origin="advisory" if advisory else "manual",
        created_by=actor_name()[:255],
    )
    if groups and not case.product:
        products = {g.software_product for g in groups if g.software_product}
        case.product = products.pop() if len(products) == 1 else None
    db.add(case)
    db.flush()
    event(db, case, "created", "Case opened" + (f" from {advisory.source_id}" if advisory else ""))
    if groups:
        add_vulnerabilities(db, case, groups, "manual")
    if advisory is not None:
        db.add(RemediationCaseAdvisory(case_id=case.id, advisory_id=advisory.id))
        linked = (db.query(VulnerabilityGroup)
                  .join(AdvisoryVulnerability, AdvisoryVulnerability.vulnerability_group_id == VulnerabilityGroup.id)
                  .filter(AdvisoryVulnerability.advisory_id == advisory.id))
        if case.lob:
            linked = linked.filter(VulnerabilityGroup.lob == case.lob)
        add_vulnerabilities(db, case, linked.all(), "advisory", detail=f"Linked the vulnerabilities {advisory.source_id} covers")
    if cves:
        found = _candidates(db, case, cves)
        if found:
            add_vulnerabilities(db, case, found, "watch",
                                detail=f"{len(found)} vulnerabilit{'y' if len(found) == 1 else 'ies'} already carry a watched CVE")
        event(db, case, "watch", f"Watching {len(cves)} CVE{'s' if len(cves) != 1 else ''}: {', '.join(cves[:10])}"
              + (" …" if len(cves) > 10 else ""))
    db.flush()
    all_groups = linked_groups(db, case)
    case.priority = priority or worst_priority(all_groups) or (advisory.severity if advisory and advisory.severity in _RANK else None)
    case.due_date = due_date or _default_due(db, case.priority)
    db.commit()
    return case


def set_status(db: Session, case: RemediationCase, status: str, closure_reason: str | None = None,
               comment: str | None = None, actor: str = "user") -> None:
    if status not in CASE_STATUSES:
        raise CaseError(f"Unknown case status {status!r}")
    if status in CLOSED:
        if closure_reason and closure_reason not in CASE_CLOSURE_REASONS:
            raise CaseError("closure_reason must be one of " + ", ".join(CASE_CLOSURE_REASONS))
        if status == "closed" and not closure_reason and not case.closure_reason:
            raise CaseError("Closing a case needs a closure_reason")
    if status == case.status and not closure_reason:
        return
    previous = case.status
    case.status = status
    if status in CLOSED:
        case.closure_reason = closure_reason or case.closure_reason or "patched"
        case.resolved_at = case.resolved_at or datetime.now(timezone.utc)
    else:
        case.closure_reason = None
        case.resolved_at = None
    detail = f"{CASE_STATUS_LABELS[previous]} → {CASE_STATUS_LABELS[status]}"
    if status in CLOSED:
        detail += f" ({case.closure_reason.replace('_', ' ')})"
    if comment and comment.strip():
        detail += f" — {comment.strip()}"
    event(db, case, "status", detail, actor)


def unseen_watch(db: Session, case: RemediationCase, groups=None) -> list[str]:
    """Watched CVEs that no linked vulnerability carries yet."""
    groups = groups if groups is not None else linked_groups(db, case)
    seen = {c.upper() for g in groups for c in (g.cve_list or [])}
    return [c for c in case.watch_cves or [] if c not in seen]


def link_watched(db: Session, group_ids: list | None = None, lob: str | None = None) -> int:
    """After an ingestion: link vulnerabilities carrying a watched CVE to their open cases.
    Restricted to `group_ids` / `lob` when given. Returns the number of links made."""
    from app.db.lob_scope import unscoped

    with unscoped():
        cases = (db.query(RemediationCase)
                 .filter(RemediationCase.status.notin_(CLOSED), func.cardinality(RemediationCase.watch_cves) > 0).all())
        made = 0
        for case in cases:
            if lob and case.lob and case.lob != lob:
                continue
            q = db.query(VulnerabilityGroup).filter(_cve_overlap(list(case.watch_cves)))
            if case.lob:
                q = q.filter(VulnerabilityGroup.lob == case.lob)
            if group_ids is not None:
                q = q.filter(VulnerabilityGroup.id.in_(list(group_ids)))
            groups = [g for g in q.all() if _product_matches(case, g)]
            if not groups:
                continue
            have = {r[0] for r in db.query(RemediationCaseVulnerability.vulnerability_group_id)
                    .filter(RemediationCaseVulnerability.case_id == case.id)}
            new = [g for g in groups if g.id not in have]
            if not new:
                continue
            watched = set(case.watch_cves)
            found = sorted({c for g in new for c in (g.cve_list or []) if c in watched})
            hosts = sum(g.open_host_count or 0 for g in new if g.solution_status != RESOLVED)
            add_vulnerabilities(
                db, case, new, "watch", actor="system",
                detail=f"A scan found {', '.join(found[:5])}{' …' if len(found) > 5 else ''} on "
                       f"{len(new)} vulnerabilit{'y' if len(new) == 1 else 'ies'} ({hosts} open host{'s' if hosts != 1 else ''})"
                       + (f" in {', '.join(sorted({g.lob for g in new if g.lob}))}" if new else ""))
            if case.status == "awaiting_verification" and any(g.solution_status != RESOLVED for g in new):
                set_status(db, case, "in_progress", comment="a watched CVE was found by a scan", actor="system")
            prio = worst_priority(linked_groups(db, case))
            if prio and (case.priority is None or _RANK[prio] < _RANK.get(case.priority, 9)):
                event(db, case, "priority", f"Priority {case.priority or 'none'} → {prio} (watched CVE found)", "system")
                case.priority = prio
            made += len(new)
        if made:
            db.commit()
    return made


def create_ticket(db: Session, case: RemediationCase, *, title: str = "", assignee: str | None = None,
                  due_date: date | None = None, notes: str | None = None, external_system: str | None = None,
                  organization: str | None = None):
    """A ticket for the case's open vulnerabilities, through the ordinary ticket workflow."""
    from app.remediation import ticketing

    groups = [g for g in linked_groups(db, case) if g.solution_status != RESOLVED]
    if not groups:
        raise CaseError("The case has no open vulnerability to put on a ticket yet")
    ticket = ticketing.create(db, [g.id for g in groups], title or f"{case.ref}: {case.title}",
                              assignee or case.owner, due_date or case.due_date,
                              notes or case.description, None, organization)
    db.add(RemediationCaseTicket(case_id=case.id, ticket_id=ticket.id))
    event(db, case, "ticket", f"Raised {ticket.ref} for {len(groups)} vulnerabilit{'y' if len(groups) == 1 else 'ies'}")
    if case.status == "open":
        set_status(db, case, "in_progress", comment=f"{ticket.ref} raised")
    db.commit()
    external_error = None
    if external_system:
        from app.remediation import external_tickets as ext

        try:
            ext.push_ticket(db, ticket, external_system)
        except ext.ExternalTicketError as exc:
            db.rollback()
            external_error = str(exc)
    return ticket, external_error


def counts_for(db: Session, case_ids: list) -> dict:
    """Per case: (vulnerabilities, open vulnerabilities, open hosts, max risk, tickets)."""
    if not case_ids:
        return {}
    rows = (db.query(RemediationCaseVulnerability.case_id, func.count(VulnerabilityGroup.id),
                     func.count(VulnerabilityGroup.id).filter(VulnerabilityGroup.solution_status != RESOLVED),
                     func.coalesce(func.sum(VulnerabilityGroup.open_host_count)
                                   .filter(VulnerabilityGroup.solution_status != RESOLVED), 0),
                     func.max(VulnerabilityGroup.risk_score).filter(VulnerabilityGroup.solution_status != RESOLVED))
            .join(VulnerabilityGroup, VulnerabilityGroup.id == RemediationCaseVulnerability.vulnerability_group_id)
            .filter(RemediationCaseVulnerability.case_id.in_(case_ids))
            .group_by(RemediationCaseVulnerability.case_id).all())
    out = {r[0]: {"vulnerabilities": r[1], "open": r[2], "hosts": int(r[3] or 0), "risk": r[4]} for r in rows}
    seen = db.execute(text(
        "SELECT cv.case_id, array_agg(DISTINCT upper(c)) FROM remediation_case_vulnerability cv "
        "JOIN vulnerability_group g ON g.id = cv.vulnerability_group_id, unnest(g.cve_list) c "
        "WHERE cv.case_id = ANY(:ids) GROUP BY cv.case_id"), {"ids": list(case_ids)}).all()
    for cid, cves in seen:
        out.setdefault(cid, {"vulnerabilities": 0, "open": 0, "hosts": 0, "risk": None})["cves"] = set(cves or [])
    for cid, n in (db.query(RemediationCaseTicket.case_id, func.count(RemediationCaseTicket.id))
                   .filter(RemediationCaseTicket.case_id.in_(case_ids)).group_by(RemediationCaseTicket.case_id)):
        out.setdefault(cid, {"vulnerabilities": 0, "open": 0, "hosts": 0, "risk": None})["tickets"] = n
    return out


# --- vendor tickets: one case, one ticket per responsible party -----------------------------
#
# A case is one problem (a PHP CVE across the estate). Its fix is split by who must do the
# work: one ticket per partner organization (OEM / MSP) for the nodes it maintains, and one
# internal ticket for the nodes no partner maintains, assigned to the LOB owner. Tickets are
# also per LOB (LOB segregation: a scoped user sees and splits only their LOB's work), so a
# vendor with nodes in two LOBs holds two tickets on the case. Each ticket covers exactly its
# (vulnerability, host) pairs (ticket_host), so a vendor sees only its own nodes in the portal.

ACTIVE_TICKET = ("open", "in_progress", "waiting_vendor")
DONE_TICKET = ("resolved", "verified")


def _open_pairs(db: Session, case: RemediationCase):
    """(group, host) for every open pair of the case's open vulnerabilities. LOB scope applies
    to every table here, so a scoped user only gets their LOBs' pairs."""
    from app.models.host_asset import HostAsset
    from app.models.host_scan import VulnHostState

    groups = [g for g in linked_groups(db, case) if g.solution_status != RESOLVED]
    if not groups:
        return []
    by_key = {g.group_key: g for g in groups}
    rows = (db.query(VulnHostState.group_key, HostAsset)
            .join(HostAsset, HostAsset.id == VulnHostState.host_asset_id)
            .filter(VulnHostState.group_key.in_(list(by_key)), VulnHostState.status == "open").all())
    return [(by_key[k], h) for k, h in rows if k in by_key]


def _party_tickets(db: Session, case: RemediationCase) -> dict:
    """(party, lob) -> the case's open ticket for that party, with the pairs it covers."""
    from app.models.ticket import Ticket, TicketHost

    rows = (db.query(RemediationCaseTicket.party, Ticket)
            .join(Ticket, Ticket.id == RemediationCaseTicket.ticket_id)
            .filter(RemediationCaseTicket.case_id == case.id, RemediationCaseTicket.party.isnot(None),
                    Ticket.status.in_(ACTIVE_TICKET)).all())
    out: dict = {}
    for party, ticket in rows:
        pairs = {(g, h) for g, h in db.query(TicketHost.vulnerability_group_id, TicketHost.host_asset_id)
                 .filter(TicketHost.ticket_id == ticket.id)}
        out.setdefault((party, ticket.lob), (ticket, pairs))
    return out


def _lob_owners(db: Session) -> dict:
    from app.models.line_of_business import LineOfBusiness

    return {name: owner for name, owner in db.query(LineOfBusiness.name, LineOfBusiness.owner_email)}


def split_plan(db: Session, case: RemediationCase) -> list[dict]:
    """What "Split into vendor tickets" would do, per (party, LOB): assets, vulnerabilities,
    pairs not on a ticket yet, and whether it creates a ticket or adds to the open one."""
    from app.remediation.ownership import INTERNAL, get_rules, party_for

    rules = get_rules(db)
    existing = _party_tickets(db, case)
    owners = _lob_owners(db)
    plan: dict = {}
    for group, host in _open_pairs(db, case):
        party = party_for(host, rules)
        key = (party, group.lob)
        entry = plan.setdefault(key, {"party": party, "kind": "internal" if party == INTERNAL else "vendor",
                                      "lob": group.lob, "pairs": set(), "groups": {}, "hosts": set()})
        entry["pairs"].add((group.id, host.id))
        entry["groups"][group.id] = group
        entry["hosts"].add(host.id)
    out = []
    for key, entry in sorted(plan.items(), key=lambda kv: (kv[0][0] == INTERNAL, kv[0][0].lower(), kv[0][1] or "")):
        ticket, covered = existing.get(key, (None, set()))
        new_pairs = entry["pairs"] - covered
        new_groups = {g for g, _ in new_pairs}
        assignee = (owners.get(entry["lob"]) or case.owner) if entry["kind"] == "internal" else entry["party"]
        out.append({
            "party": entry["party"], "kind": entry["kind"], "lob": entry["lob"],
            "organization": None if entry["kind"] == "internal" else entry["party"], "assignee": assignee,
            "assets": len(entry["hosts"]), "vulnerabilities": len(entry["groups"]), "pairs": len(entry["pairs"]),
            "new_pairs": len(new_pairs), "new_vulnerabilities": len(new_groups),
            "action": "create" if ticket is None else ("add" if new_pairs else "none"),
            "ticket": {"id": str(ticket.id), "ref": ticket.ref, "status": ticket.status} if ticket is not None else None,
            "_pairs": entry["pairs"], "_new": new_pairs, "_groups": entry["groups"], "_ticket": ticket,
        })
    return out


def public_plan(plan: list[dict]) -> list[dict]:
    return [{k: v for k, v in p.items() if not k.startswith("_")} for p in plan]


def split_tickets(db: Session, case: RemediationCase, *, external_system: str | None = None,
                  parties: list[str] | None = None) -> dict:
    """Create the vendor / internal tickets the plan names (idempotent: a party that already
    holds an open ticket on the case gets only the pairs it does not cover yet)."""
    from app.models.ticket import TicketHost, TicketVulnerability
    from app.remediation import ticketing

    if case.status == "closed":
        raise CaseError("The case is closed")
    plan = split_plan(db, case)
    if not plan:
        raise CaseError("The case has no open vulnerability on any host yet - nothing to split")
    wanted = {p.lower() for p in parties} if parties else None
    created, updated = [], []
    for entry in plan:
        if wanted is not None and entry["party"].lower() not in wanted:
            continue
        if entry["action"] == "none":
            continue
        label = "Internal" if entry["kind"] == "internal" else entry["party"]
        if entry["action"] == "create":
            group_ids = list(entry["_groups"])
            ticket = ticketing.create(
                db, group_ids, f"{case.ref} · {label}: {case.title}"[:300], entry["assignee"], case.due_date,
                case.description, None, entry["organization"], commit=False)
            for gid, hid in sorted(entry["_pairs"], key=str):
                db.add(TicketHost(ticket_id=ticket.id, vulnerability_group_id=gid, host_asset_id=hid))
            db.add(RemediationCaseTicket(case_id=case.id, ticket_id=ticket.id, party=entry["party"]))
            ticketing.event(db, ticket, "created",
                            f"Split from {case.ref} for {label}: {entry['assets']} asset{'s' if entry['assets'] != 1 else ''}, "
                            f"{entry['vulnerabilities']} vulnerabilit{'y' if entry['vulnerabilities'] == 1 else 'ies'}")
            created.append((entry, ticket))
        else:
            ticket = entry["_ticket"]
            have = {r[0] for r in db.query(TicketVulnerability.vulnerability_group_id)
                    .filter(TicketVulnerability.ticket_id == ticket.id)}
            new_groups = sorted({g for g, _ in entry["_new"]} - have, key=str)
            for gid in new_groups:
                db.add(TicketVulnerability(ticket_id=ticket.id, vulnerability_group_id=gid))
            for gid, hid in sorted(entry["_new"], key=str):
                db.add(TicketHost(ticket_id=ticket.id, vulnerability_group_id=gid, host_asset_id=hid))
            hosts = len({h for _, h in entry["_new"]})
            ticketing.event(db, ticket, "linked",
                            f"{case.ref} re-split: added {len(new_groups)} vulnerabilit{'y' if len(new_groups) == 1 else 'ies'} "
                            f"on {hosts} asset{'s' if hosts != 1 else ''}")
            db.flush()
            ticket.priority = ticketing.worst_priority(ticketing.linked_groups(db, ticket)) or ticket.priority
            updated.append((entry, ticket))
    if created or updated:
        parts = [f"{t.ref} ({'Internal' if e['kind'] == 'internal' else e['party']}, {e['lob']})" for e, t in created]
        if parts:
            event(db, case, "ticket", f"Split into {len(created)} ticket{'s' if len(created) != 1 else ''}: {', '.join(parts)}")
        if updated:
            event(db, case, "ticket", "Added new vulnerabilities to " + ", ".join(t.ref for _, t in updated))
        if case.status == "open":
            set_status(db, case, "in_progress", comment="split into vendor tickets")
    db.commit()
    external_errors = {}
    if external_system and created:
        from app.remediation import external_tickets as ext

        for _, ticket in created:
            try:
                ext.push_ticket(db, ticket, external_system)
            except ext.ExternalTicketError as exc:
                db.rollback()
                external_errors[ticket.ref] = str(exc)
    return {
        "created": [{"id": str(t.id), "ref": t.ref, "party": e["party"], "lob": e["lob"]} for e, t in created],
        "updated": [{"id": str(t.id), "ref": t.ref, "party": e["party"], "lob": e["lob"],
                     "added_pairs": len(e["_new"])} for e, t in updated],
        "external_errors": external_errors,
    }


def ticket_progress(db: Session, ticket_ids: list) -> dict:
    """ticket id -> (fixed, total): pairs no longer open for a ticket split by host, else its
    vulnerabilities that are resolved. Counted from scan data, never typed in."""
    from app.models.host_scan import VulnHostState
    from app.models.ticket import TicketHost, TicketVulnerability

    if not ticket_ids:
        return {}
    out: dict = {}
    rows = (db.query(TicketHost.ticket_id, func.count(TicketHost.id),
                     func.count(TicketHost.id).filter(func.coalesce(VulnHostState.status, "fixed") != "open"))
            .join(VulnerabilityGroup, VulnerabilityGroup.id == TicketHost.vulnerability_group_id)
            .outerjoin(VulnHostState, (VulnHostState.group_key == VulnerabilityGroup.group_key)
                       & (VulnHostState.host_asset_id == TicketHost.host_asset_id))
            .filter(TicketHost.ticket_id.in_(ticket_ids)).group_by(TicketHost.ticket_id).all())
    for tid, total, fixed in rows:
        out[tid] = (int(fixed), int(total))
    rest = [t for t in ticket_ids if t not in out]
    if rest:
        for tid, total, fixed in (
                db.query(TicketVulnerability.ticket_id, func.count(VulnerabilityGroup.id),
                         func.count(VulnerabilityGroup.id).filter(VulnerabilityGroup.solution_status == RESOLVED))
                .join(VulnerabilityGroup, VulnerabilityGroup.id == TicketVulnerability.vulnerability_group_id)
                .filter(TicketVulnerability.ticket_id.in_(rest)).group_by(TicketVulnerability.ticket_id)):
            out[tid] = (int(fixed), int(total))
    return out


def cases_of_ticket(db: Session, ticket) -> list[RemediationCase]:
    db.flush()
    return (db.query(RemediationCase).join(RemediationCaseTicket, RemediationCaseTicket.case_id == RemediationCase.id)
            .filter(RemediationCaseTicket.ticket_id == ticket.id).all())


def rollup(db: Session, case: RemediationCase, actor: str = "system") -> str | None:
    """Case status from its tickets: every ticket done -> awaiting verification, or resolved
    once a rescan verified every one; a ticket back at work reopens a waiting / resolved case.
    A closed case (closed by hand with a reason) is left alone. Returns the new status."""
    from app.models.ticket import Ticket

    if case.status == "closed":
        return None
    db.flush()  # the ticket status just set (sessions here do not autoflush)
    statuses = [s for (s,) in db.query(Ticket.status).join(RemediationCaseTicket, RemediationCaseTicket.ticket_id == Ticket.id)
                .filter(RemediationCaseTicket.case_id == case.id)]
    if not statuses:
        return None
    target = None
    if all(s in DONE_TICKET for s in statuses):
        target = "resolved" if all(s == "verified" for s in statuses) else "awaiting_verification"
        comment = ("every ticket verified by rescan" if target == "resolved"
                   else f"all {len(statuses)} ticket{'s' if len(statuses) != 1 else ''} done; waiting for a rescan")
    elif case.status in ("awaiting_verification", "resolved") or (case.status == "open" and any(s != "open" for s in statuses)):
        target = "in_progress"
        comment = "a ticket is open again" if case.status != "open" else "work started on a ticket"
    if target and target != case.status:
        set_status(db, case, target, "patched" if target == "resolved" else None, comment=comment, actor=actor)
        return target
    return None


def rollup_for_ticket(db: Session, ticket, actor: str = "system") -> None:
    for case in cases_of_ticket(db, ticket):
        rollup(db, case, actor)
