"""Row-level LOB scope for signed-in users with `lob_scope` set.

A non-admin user whose `lob_scope` lists LOB names sees only those LOBs' data, on every
route: vulnerability lists, counts, exports, dashboards, analytics, hosts, tickets, scans,
raw findings, host scans, inventory imports and the LOB list itself. Enforced once, here, as
ORM-wide criteria (`with_loader_criteria`) added to every ORM statement run while that user's
request is being served - so a route that forgets a filter cannot leak another LOB, and
aggregates (dashboards) agree with the lists.

Admins, users with an empty scope, background jobs and the test harness (no signed-in user)
are unrestricted. Internal recomputation that must see the whole estate even when a scoped
user triggered it (rescoring by dedup key, regrouping, exception flags, lifecycle refresh)
runs under `unscoped()` - see the `@unscoped_fn` uses.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools

from sqlalchemy import event, select
from sqlalchemy.orm import Session, with_loader_criteria

_NO_ACCESS = "__no_lob_access__"
_bypass: contextvars.ContextVar[bool] = contextvars.ContextVar("lob_scope_bypass", default=False)


def active_scope() -> list[str] | None:
    """LOB names the current request is limited to, or None for no limit."""
    if _bypass.get():
        return None
    from app.auth import current_user

    user = current_user.get()
    if user is None:
        return None
    # Reading the user may refresh an expired row - a query that must not be scoped itself.
    with unscoped():
        try:
            role, raw = user.role, list(user.lob_scope or [])
        except Exception:  # noqa: BLE001 - unreadable user row: fail closed, show nothing
            return [_NO_ACCESS]
    if role == "admin":
        return None
    scope = [s for s in raw if s]
    return scope or None


def in_scope(lob: str | None) -> bool:
    scope = active_scope()
    return scope is None or (lob is not None and lob in scope)


@contextlib.contextmanager
def unscoped():
    token = _bypass.set(True)
    try:
        yield
    finally:
        _bypass.reset(token)


def unscoped_fn(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with unscoped():
            return fn(*args, **kwargs)
    return wrapper


@event.listens_for(Session, "do_orm_execute")
def _add_scope_criteria(state) -> None:
    if not (state.is_select or state.is_update or state.is_delete):
        return
    scope = active_scope()
    if scope is None:
        return
    from app.models.finding import NormalizedFinding, RawFinding
    from app.models.host_asset import HostAsset
    from app.models.host_scan import HostScan, VulnHostState
    from app.models.inventory_import import InventoryImport, InventoryRecord
    from app.models.line_of_business import LineOfBusiness
    from app.models.remediation_case import RemediationCase
    from app.models.sbom import SbomSnapshot
    from app.models.scan_import import ScanImport
    from app.models.ticket import Ticket
    from app.models.vulnerability_group import VulnerabilityGroup

    names = tuple(sorted(scope))
    # The scope's LOB, scan and inventory ids, resolved once per data version (app/cache.py)
    # instead of as nested sub-selects in every statement of the request.
    lob_id_list, scan_id_list, inventory_id_list = _scope_ids(state.session, names)
    lob_ids = list(lob_id_list)
    # Scan- and inventory-level rows carry the LOB only through their import.
    scan_ids = list(scan_id_list)
    raw_ids = select(RawFinding.id).where(RawFinding.scan_import_id.in_(scan_ids)).scalar_subquery()
    inventory_ids = list(inventory_id_list)
    state.statement = state.statement.options(
        with_loader_criteria(VulnerabilityGroup, VulnerabilityGroup.lob.in_(names), include_aliases=True),
        with_loader_criteria(HostAsset, HostAsset.lob.in_(names), include_aliases=True),
        with_loader_criteria(Ticket, Ticket.lob.in_(names), include_aliases=True),
        # A case without a LOB spans the estate: only an unscoped user sees it.
        with_loader_criteria(RemediationCase, RemediationCase.lob.in_(names), include_aliases=True),
        with_loader_criteria(VulnHostState, VulnHostState.lob.in_(names), include_aliases=True),
        with_loader_criteria(LineOfBusiness, LineOfBusiness.name.in_(names), include_aliases=True),
        with_loader_criteria(SbomSnapshot, SbomSnapshot.lob_id.in_(lob_ids), include_aliases=True),
        with_loader_criteria(ScanImport, ScanImport.lob_id.in_(lob_ids), include_aliases=True),
        with_loader_criteria(RawFinding, RawFinding.scan_import_id.in_(scan_ids), include_aliases=True),
        with_loader_criteria(NormalizedFinding, NormalizedFinding.raw_finding_id.in_(raw_ids),
                             include_aliases=True),
        with_loader_criteria(HostScan, HostScan.scan_import_id.in_(scan_ids), include_aliases=True),
        with_loader_criteria(InventoryImport, InventoryImport.lob_id.in_(lob_ids), include_aliases=True),
        with_loader_criteria(InventoryRecord, InventoryRecord.inventory_import_id.in_(inventory_ids),
                             include_aliases=True),
    )


from app.cache import memo as _memo  # noqa: E402


@_memo(namespaces=("data",), copy_result=False)
def _scope_ids(db: Session, names: tuple[str, ...]) -> tuple[tuple, tuple, tuple]:
    """(LOB ids, scan import ids, inventory import ids) of these LOB names - read unscoped."""
    from app.models.inventory_import import InventoryImport
    from app.models.line_of_business import LineOfBusiness
    from app.models.scan_import import ScanImport

    with unscoped():
        lob_ids = tuple(r[0] for r in db.query(LineOfBusiness.id).filter(LineOfBusiness.name.in_(names)))
        if not lob_ids:
            return (), (), ()
        scan_ids = tuple(r[0] for r in db.query(ScanImport.id).filter(ScanImport.lob_id.in_(lob_ids)))
        inventory_ids = tuple(
            r[0] for r in db.query(InventoryImport.id).filter(InventoryImport.lob_id.in_(lob_ids)))
    return lob_ids, scan_ids, inventory_ids


def get_scoped(db: Session, model, ident):
    """`db.get` that also honours the scope for a row already in the session's identity map
    (which `db.get` returns without a query, so the ORM-wide criteria never see it)."""
    obj = db.get(model, ident)
    if obj is None or active_scope() is None:
        return obj
    from app.models.line_of_business import LineOfBusiness

    if isinstance(obj, LineOfBusiness):
        lob = obj.name
    elif hasattr(obj, "lob"):
        lob = obj.lob
    elif hasattr(obj, "lob_id"):  # scan and inventory imports name their LOB by id
        with unscoped():
            row = db.get(LineOfBusiness, obj.lob_id) if obj.lob_id else None
        lob = row.name if row is not None else None
    else:
        return obj
    return obj if in_scope(lob) else None
