"""Core data model and constants for ``doxtr-secops``."""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .taxonomy import is_bridge_zones

ITEM_TYPES = frozenset({
    "cve",
    "advisory",
    "bug_bounty",
    "risk",
    "incident",
})

ITEM_TYPE_LABELS: Dict[str, str] = {
    "cve": "CVE",
    "advisory": "Security Advisory",
    "bug_bounty": "Bug Bounty",
    "risk": "Risk",
    "incident": "Incident",
}

ITEM_TYPE_ALIASES: Dict[str, str] = {
    "cve": "cve",
    "advisory": "advisory",
    "secadv": "advisory",
    "security_advisory": "advisory",
    "security-advisory": "advisory",
    "sa": "advisory",
    "bug_bounty": "bug_bounty",
    "bug-bounty": "bug_bounty",
    "bugbounty": "bug_bounty",
    "bounty": "bug_bounty",
    "risk": "risk",
    "incident": "incident",
    "inc": "incident",
}

CATEGORY_ORDER: Tuple[str, ...] = (
    "Incident",
    "CVE (KEV)",
    "Security Advisory (KEV)",
    "Bug Bounty (KEV)",
    "CVE",
    "Security Advisory",
    "Bug Bounty",
    "Risk",
)


def resolve_item_type(raw: Optional[str]) -> str:
    """Resolve user/spreadsheet item type aliases (e.g. ``secadv`` -> ``advisory``)."""
    clean = (raw or "").strip().lower()
    if not clean:
        return ""
    return ITEM_TYPE_ALIASES.get(clean, clean)


def item_type_label(item_type: Optional[str]) -> str:
    """Return human-readable label for a canonical item type."""
    canon = resolve_item_type(item_type)
    if not canon:
        return "Unknown"
    return ITEM_TYPE_LABELS.get(canon, canon.upper())


def finding_category_label(item: "ItemRecord") -> str:
    """Return combined ``Type + KEV`` category label (e.g. ``CVE (KEV)``, ``Risk``)."""
    canon = resolve_item_type(item.item_type)
    base = item_type_label(canon)
    if item.kev and canon != "incident":
        return f"{base} (KEV)"
    return base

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
    value_stream: str = ""
    art: str = ""
    environment: str = ""
    exposure: Tuple[str, ...] = ()
    target_exposures: Tuple[str, ...] = ()
    component_exposures: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    raw_exposure: str = ""
    components: Tuple[ComponentSpec, ...] = ()
    raw_components: str = ""
    criticality: str = ""
    data_classification: str = ""
    auth_boundary: str = ""
    compliance: Tuple[str, ...] = ()
    row_number: int = 0
    source: str = ""

    @property
    def is_internet_facing(self) -> bool:
        """Return ``True`` when the target is exposed to the internet."""
        return "internet" in self.exposure

    @property
    def is_network_bridge(self) -> bool:
        """Return ``True`` when the target bridges external and internal networks."""
        return is_bridge_zones(self.exposure)

    @property
    def max_exposure(self) -> str:
        """Return the highest-risk canonical exposure zone declared on this target."""
        return self.exposure[0] if self.exposure else ""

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
    exploit_maturity: str = ""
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
    compensating_control: str = ""
    reachability: str = ""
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
    exposure: Tuple[str, ...] = ()
    max_exposure: str = ""
    is_internet_facing: bool = False
    is_network_bridge: bool = False
    priority: str = "scheduled"
    priority_label: str = "scheduled (P2)"
    priority_score: int = 0
    base_priority_score: int = 0
    priority_rank: int = 2
    priority_reasons: Tuple[str, ...] = ()
    criticality_label: str = ""
    environment_label: str = ""
    data_classification_label: str = ""
    compensating_control: str = ""
    reachability: str = ""
    cvss_network_vector: bool = False
    cvss_zero_click_unauth: bool = False

    @property
    def is_active_incident(self) -> bool:
        """Return ``True`` when the finding is an open security incident."""
        return self.item.item_type == "incident" and self.state_bucket == "open"

    @property
    def exposure_label(self) -> str:
        """Compact comma-separated list of effective exposure zones."""
        return ", ".join(self.exposure) if self.exposure else "-"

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
    internet_open_count: int = 0
    bridge_open_count: int = 0
    immediate_open_count: int = 0
    urgent_open_count: int = 0
    active_incident_open_count: int = 0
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
    by_priority: Dict[str, int] = field(default_factory=dict)
    by_exposure: Dict[str, int] = field(default_factory=dict)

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
class TargetHealth:
    """Aggregated security health summary for one target / application."""

    target_id: str
    target_name: str
    value_stream: str = ""
    art: str = ""
    team: str = ""
    environment: str = ""
    exposure: Tuple[str, ...] = ()
    is_internet_facing: bool = False
    is_network_bridge: bool = False
    criticality_label: str = ""
    max_score: int = 0
    max_priority: str = "defer"
    max_priority_label: str = "defer (P3)"
    open_count: int = 0
    closed_count: int = 0
    p0_count: int = 0
    p1_count: int = 0
    active_incident_count: int = 0
    overdue_count: int = 0
    kev_open_count: int = 0
    posture_summary: str = "Clean"


@dataclass
class ActiveFinding:
    """Aggregated active-work dashboard roll-up for a single finding (CVE/Risk/Advisory/etc.)."""

    item: ItemRecord
    category: str
    type_label: str
    total_targets: int = 0
    open_count: int = 0
    in_progress_count: int = 0
    unpatched_count: int = 0
    closed_count: int = 0
    overdue_count: int = 0
    implied_count: int = 0
    internet_open_count: int = 0
    bridge_open_count: int = 0
    max_score: int = 0
    max_priority: str = "defer"
    max_priority_label: str = "defer (P3)"
    max_priority_rank: int = 1
    open_teams: Tuple[str, ...] = ()
    open_arts: Tuple[str, ...] = ()
    open_value_streams: Tuple[str, ...] = ()
    open_targets: Tuple[str, ...] = ()
    planned_pis: Tuple[str, ...] = ()
    planned_sprints: Tuple[str, ...] = ()
    planned_summary: str = ""
    earliest_due: Optional[datetime.date] = None
    max_open_age_days: Optional[int] = None
    work_state: str = "unpatched"

    @property
    def closed_ratio(self) -> float:
        """Return closed fraction across affected targets in ``[0.0, 1.0]``."""
        return (self.closed_count / self.total_targets) if self.total_targets else 0.0

    @property
    def is_active_incident(self) -> bool:
        """Return ``True`` when the finding is an incident with remaining open targets."""
        return resolve_item_type(self.item.item_type) == "incident" and self.open_count > 0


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
    taxonomy: Any = None
