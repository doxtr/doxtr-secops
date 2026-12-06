"""Core data model and constants for ``doxtr-secops``."""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ITEM_TYPES = frozenset({
    "cve",
    "advisory",
    "bug_bounty",
    "risk",
    "incident",
})

SEVERITIES: Tuple[str, ...] = ("critical", "high", "medium", "low")
SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

OPEN_STATUSES = frozenset({"unpatched", "in_progress"})
CLOSED_STATUSES = frozenset({
    "patched",
    "upgraded",
    "mitigated",
    "accepted",
    "not_applicable",
})
ALL_STATUSES = OPEN_STATUSES | CLOSED_STATUSES

REMEDIATION_TYPES = frozenset({
    "patch",
    "version_upgrade",
    "config_mitigation",
    "workaround",
    "risk_acceptance",
})

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVE_FIND_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True)
class ComponentSpec:
    """A component declared on a target (with optional deployed version)."""

    name: str
    norm_name: str
    version: Optional[str] = None
    raw: str = ""


@dataclass
class TargetRecord:
    """A deployable service, container, VM, or rebranded internal product."""

    target_id: str
    target_name: str
    team: str
    department: str = ""
    environment: str = ""
    components: Tuple[ComponentSpec, ...] = ()
    raw_components: str = ""
    criticality: str = ""
    row_number: int = 0
    source: str = ""

    @property
    def component_map(self) -> Dict[str, List[ComponentSpec]]:
        """Return mapping ``norm_name -> [ComponentSpec, ...]``."""
        mapping: Dict[str, List[ComponentSpec]] = {}
        for comp in self.components:
            mapping.setdefault(comp.norm_name, []).append(comp)
        return mapping


@dataclass
class ItemRecord:
    """A security finding (CVE, advisory, bug bounty, risk, or incident)."""

    item_id: str
    item_type: str
    title: str
    severity: str
    affected_components: Tuple[str, ...] = ()
    affected_versions: str = ""
    affected_version_map: Dict[str, str] = field(default_factory=dict)
    fixed_version: str = ""
    raised_at: Optional[datetime.date] = None
    due_date: Optional[datetime.date] = None
    owner_team: str = ""
    cve_ids: Tuple[str, ...] = ()
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    cwe: Tuple[str, ...] = ()
    kev: bool = False
    epss: Optional[float] = None
    url: str = ""
    tags: Tuple[str, ...] = ()
    row_number: int = 0
    source: str = ""


@dataclass
class RemediationRecord:
    """Single-row team remediation record keyed by (item_id, target_id[, component])."""

    item_id: str
    target_id: str
    component: str = ""
    status: str = ""
    current_version: str = ""
    remediation_type: str = ""
    reported_by: str = ""
    started_at: Optional[datetime.date] = None
    resolved_at: Optional[datetime.date] = None
    planned_pi: str = ""
    planned_sprint: str = ""
    planned_date: Optional[datetime.date] = None
    ticket: str = ""
    notes: str = ""
    row_number: int = 0
    source: str = ""

    @property
    def key(self) -> Tuple[str, str, str]:
        """Effective deduplication key ``(item_id, target_id, component_norm)``."""
        return (self.item_id.strip(), self.target_id.strip(), self.component.strip().lower())


@dataclass
class ValidationIssue:
    """Validation finding or guardrail warning generated during dataset build."""

    severity: str  # "info" | "warning" | "error"
    code: str
    message: str
    source: str = ""
    row_number: int = 0
    item_id: str = ""
    target_id: str = ""

    def format_location(self) -> str:
        """Return a human-readable file/row location string."""
        if self.source and self.row_number:
            return f"{self.source}:{self.row_number}"
        if self.source:
            return self.source
        return "doxtr-secops"


@dataclass
class ResolvedExposure:
    """Joined and evaluated state of one ``(item, target[, component])`` exposure."""

    key: Tuple[str, str, str]
    item: ItemRecord
    target: TargetRecord
    component: str = ""
    detected_version: Optional[str] = None
    remediation: Optional[RemediationRecord] = None
    is_implied: bool = False
    status: str = "unpatched"
    state_bucket: str = "open"
    current_version: str = ""
    remediation_type: str = ""
    reported_by: str = ""
    started_at: Optional[datetime.date] = None
    resolved_at: Optional[datetime.date] = None
    planned_pi: str = ""
    planned_sprint: str = ""
    planned_date: Optional[datetime.date] = None
    planned_window: Optional[Tuple[datetime.date, datetime.date]] = None
    planned_source: str = ""
    ticket: str = ""
    notes: str = ""
    time_to_fix_days: Optional[int] = None
    active_days: Optional[int] = None
    open_age_days: Optional[int] = None
    is_overdue: bool = False
    overdue_reasons: Tuple[str, ...] = ()
    is_unplanned: bool = False
    is_unplanned_past_grace: bool = False

    @property
    def planned_label(self) -> str:
        """Compact label for planned PI / sprint / date."""
        parts: List[str] = []
        if self.planned_pi:
            parts.append(self.planned_pi)
        if self.planned_sprint:
            parts.append(self.planned_sprint)
        if parts:
            label = " / ".join(parts)
            if self.planned_window:
                return f"{label} ({self.planned_window[1].isoformat()})"
            return label
        if self.planned_date is not None:
            return self.planned_date.isoformat()
        return ""


@dataclass
class GroupMetrics:
    """Aggregated open/closed and time-to-fix metrics for one group slice."""

    name: str
    total: int = 0
    open_count: int = 0
    closed_count: int = 0
    implied_count: int = 0
    overdue_count: int = 0
    unplanned_count: int = 0
    kev_open_count: int = 0
    ttf_count: int = 0
    ttf_avg_days: Optional[float] = None
    ttf_median_days: Optional[float] = None
    ttf_min_days: Optional[int] = None
    ttf_max_days: Optional[int] = None
    ttf_p90_days: Optional[float] = None
    active_ttf_avg_days: Optional[float] = None
    active_ttf_median_days: Optional[float] = None
    open_age_avg_days: Optional[float] = None
    open_age_max_days: Optional[int] = None
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_status: Dict[str, int] = field(default_factory=dict)
    by_type: Dict[str, int] = field(default_factory=dict)

    @property
    def closed_ratio(self) -> float:
        """Return closed fraction in ``[0.0, 1.0]``."""
        return (self.closed_count / self.total) if self.total else 0.0


@dataclass
class SummaryMetrics:
    """Overall and grouped remediation summary metrics."""

    overall: GroupMetrics
    group_by: str
    groups: List[GroupMetrics] = field(default_factory=list)


@dataclass
class SecopsDataset:
    """Complete loaded, validated, and exposure-resolved security dataset."""

    targets: Dict[str, TargetRecord]
    items: Dict[str, ItemRecord]
    remediations: List[RemediationRecord]
    exposures: List[ResolvedExposure]
    issues: List[ValidationIssue]
    today: datetime.date
    source_files: Tuple[str, ...] = ()
    period_entries: List[Tuple[str, datetime.date, datetime.date, str]] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
