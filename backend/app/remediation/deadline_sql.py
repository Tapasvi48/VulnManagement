"""The remediation deadline rules of app/remediation/deadlines.py as SQL expressions, so the
deadline register, the CISO overview and the vulnerability list compute SLA days, due dates
and states for lakhs of vulnerabilities in Postgres instead of loading every row.

The rules are exactly those of `deadlines.sla_days_for` / `deadlines.tracking_for`:

* SLA days come from the priority bucket; on a node whose (integer) criticality is at or
  above the policy threshold the allowance is `max(1, round(days * factor))` - computed here
  in Python per bucket (Python's rounding), so SQL only picks one of a few constants;
* the due date is first seen + SLA days (a vulnerability never seen counts as seen now);
* the state is decided in the order resolved, exception, unscored, overdue, due soon, on track.

"Exception" is the denormalised in-force flag on the row (exception_ref / exception_expires_at,
kept by app/remediation/exceptions.py::refresh_exception_flags) - the same flag the lists,
tab counts and the prioritized filter read, so every screen agrees on what is accepted risk.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import and_, case, func, literal, or_

from app.models.vulnerability_group import VulnerabilityGroup as G
from app.remediation.deadlines import BUCKETS

STATE_ORDER = ("overdue", "due_soon", "on_track", "exception", "unscored", "resolved")
BUCKET_ORDER = ("critical", "high", "medium", "low")


def node_criticality_expr():
    """The node criticality the last scoring run used (score_breakdown.node_criticality.value),
    truncated to an integer like deadlines.node_criticality_of; NULL when it is not a number.
    Read from the stored generated column vulnerability_group.sla_node_criticality (migration
    0059_vm), so the breakdown JSON is not de-TOASTed for every row and every use."""
    return G.sla_node_criticality


def sla_days_expr(policy: dict):
    """SLA days of each row under `policy` (NULL without a priority)."""
    threshold = policy["critical_node_threshold"]
    factor = policy["critical_node_factor"]
    crit = node_criticality_expr()
    whens = []
    for bucket in BUCKETS:
        days = policy["sla_days"][bucket]
        reduced = max(1, round(days * factor))
        if threshold > 0 and reduced != days:
            whens.append((and_(G.priority_bucket == bucket, crit >= threshold), reduced))
        whens.append((G.priority_bucket == bucket, days))
    return case(*whens, else_=None)


def due_at_expr(policy: dict, now: datetime):
    days = sla_days_expr(policy)
    return func.coalesce(G.first_seen_at, literal(now)) + func.make_interval(0, 0, 0, days)


def exception_in_force(now: datetime):
    return and_(G.exception_ref.isnot(None), or_(G.exception_expires_at.is_(None), G.exception_expires_at > now))


def state_expr(policy: dict, now: datetime):
    from datetime import timedelta

    due = due_at_expr(policy, now)
    return case(
        (G.solution_status == "resolved", literal("resolved")),
        (exception_in_force(now), literal("exception")),
        (sla_days_expr(policy).is_(None), literal("unscored")),
        (due < now, literal("overdue")),
        (due <= now + timedelta(days=policy["due_soon_days"]), literal("due_soon")),
        else_=literal("on_track"),
    )


def rank_expr(expr, order) -> case:
    return case(*[(expr == v, i) for i, v in enumerate(order)], else_=len(order))
