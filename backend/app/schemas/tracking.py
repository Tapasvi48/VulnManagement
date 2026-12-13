import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class RemediationPolicy(BaseModel):
    sla_days: dict[str, int]
    critical_node_threshold: int = Field(ge=0, le=10)
    critical_node_factor: float = Field(ge=0.1, le=1.0)
    due_soon_days: int = Field(ge=0, le=365)
    followup_interval_days: int = Field(ge=1, le=365)
    auto_close: bool
    close_across_policies: bool = False


class TrackingOut(BaseModel):
    """Deadline, follow-up and exception state of one vulnerability."""

    group_id: uuid.UUID
    solution_status: str
    state: str
    sla_days: int | None
    due_at: datetime | None
    days_left: float | None
    age_days: float
    first_seen_at: datetime | None
    resolved_at: datetime | None
    closed_reason: str | None
    vendor_name: str | None
    vendor_case_ref: str | None
    next_followup_at: datetime | None
    last_followup_at: datetime | None
    followup_count: int
    # The in-force exception (SOD) covering this vulnerability, if any.
    exception_id: uuid.UUID | None = None
    exception_ref: str | None = None
    exception_reason: str | None = None
    exception_approver: str | None = None
    exception_expires_at: datetime | None = None
    # Hosts it is still open on / was fixed on, from the per-host replay.
    hosts_open: int = 0
    hosts_fixed: int = 0


class TrackingUpdate(BaseModel):
    solution_status: str | None = None
    vendor_name: str | None = None
    vendor_case_ref: str | None = None
    # ISO date/datetime; omit to keep, empty string to clear.
    next_followup_at: datetime | None = None
    note: str | None = None


class ExceptionIn(BaseModel):
    reference: str = Field(min_length=1, max_length=128)
    reason: str = ""
    approver: str = ""
    expires_at: datetime | None = None


class EventOut(BaseModel):
    id: uuid.UUID
    kind: str
    detail: str
    actor: str
    created_at: datetime


class TrackingDetail(TrackingOut):
    events: list[EventOut]


class DeadlineRow(TrackingOut):
    vulnerability_name: str
    node_type: str
    lob: str
    owner: str | None
    priority_bucket: str | None
    risk_score: float | None
    host_count: int
    cve_list: list[str]


class DeadlineList(BaseModel):
    counts: dict[str, int]
    # Per solution status (solution_available / solution_not_available / no_remark / resolved).
    status_counts: dict[str, int]
    total: int
    items: list[DeadlineRow]
    lobs: list[str] = []
    node_types: list[str] = []


class BreakdownRow(BaseModel):
    key: str
    open: int
    critical: int
    high: int
    overdue: int
    exceptions: int
    rollout_pending: int
    no_solution: int
    no_remark: int
    new_this_month: int
    closed_this_week: int
    remediated_this_month: int
    hosts_fixed_this_month: int
    unique_cves: int


class TrendPoint(BaseModel):
    week_start: str
    opened: int
    closed: int
    hosts_fixed: int = 0


class DimensionChoice(BaseModel):
    key: str
    label: str


class CisoOverview(BaseModel):
    as_of: datetime
    open_total: int
    # Every open (vulnerability, host) pair - "total vulnerabilities".
    open_instances: int = 0
    # Critical / high / ... split of each headline count.
    open_instances_by_priority: dict[str, int] = {}
    cves_by_priority: dict[str, int] = {}
    open_by_priority: dict[str, int]
    # Same definition as the vulnerability list's Prioritized tab and /api/vulnerabilities/counts:
    # open, scored at or above the prioritize threshold, no in-force exception.
    prioritized: int = 0
    unique_cves_open: int
    closed_this_week: int
    closed_this_month: int
    auto_closed_this_month: int
    # Remediation, counted three ways (see routes/tracking.py::ciso_overview):
    #   remediated_*     - vulnerabilities closed in the period, verified by rescan or by hand
    #   verified_*       - of those, confirmed by a rescan no longer finding them
    #   hosts_fixed_*    - (vulnerability, host) pairs a rescan confirmed fixed in the period
    remediated_this_week: int
    remediated_this_month: int
    verified_this_month: int
    hosts_fixed_this_week: int
    hosts_fixed_this_month: int
    remediation_rate: float | None
    new_this_week: int
    new_this_month: int
    new_unique_cves_this_month: int
    overdue: int
    due_soon: int
    within_sla: int
    exceptions: int
    exception_records: int
    exceptions_expiring_30d: int
    # Open vulnerabilities per solution status.
    status_counts: dict[str, int]
    exploited_open: int
    # Scan coverage of the assets in scope: never scanned / not scanned in 30 days / last
    # scan was not credentialed (local checks did not run).
    assets_total: int = 0
    assets_stale_30d: int = 0
    assets_uncredentialed: int = 0
    # Mean days from first seen to closed, over vulnerabilities closed in the last 90 days.
    mean_days_to_close: float | None
    trend: list[TrendPoint]
    dimension: str
    dimensions: list[DimensionChoice]
    breakdown: list[BreakdownRow]
