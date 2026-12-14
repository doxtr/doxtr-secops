"""Core exposure evaluation, validation, filtering, grouping, sorting, and metrics."""

from __future__ import annotations

import datetime
import math
import re
import statistics
from dataclasses import replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from doxtr_data_core.periods import ResolutionContext, Window
from doxtr_data_core.query import QueryError, evaluate_query, safe_match

from .loader import LoadedTables
from .model import (
    ALL_STATUSES,
    CATEGORY_ORDER,
    CLOSED_STATUSES,
    CVE_ID_RE,
    ITEM_TYPES,
    OPEN_STATUSES,
    REMEDIATION_TYPES,
    SEVERITIES,
    SEVERITY_RANK,
    ActiveFinding,
    GroupMetrics,
    ItemRecord,
    RemediationRecord,
    ResolvedExposure,
    SecopsDataset,
    SummaryMetrics,
    TargetHealth,
    TargetRecord,
    ValidationIssue,
    finding_category_label,
    item_type_label,
    resolve_item_type,
)
from .periods import resolve_planned_window
from .scoring import compute_priority, resolve_effective_exposure
from .taxonomy import (
    AUTH_BOUNDARIES,
    COMPENSATING_CONTROLS,
    EXPLOIT_MATURITIES,
    EXPOSURE_RANK,
    EXPOSURE_ZONES,
    REACHABILITIES,
    TaxonomyConfig,
    TaxonomyMap,
    parse_exposure_spec,
    resolve_auth_boundary,
    resolve_compensating_control,
    resolve_exploit_maturity,
    resolve_exposure_zone,
    resolve_reachability,
    sort_exposure_zones,
)
from .versions import version_matches_expression


def _normalize_and_validate_target(
    target: TargetRecord,
    taxonomy: TaxonomyConfig,
    issues: List[ValidationIssue],
) -> TargetRecord:
    if not target.team:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="missing_target_team",
                message=f"Target {target.target_id!r} is missing required team.",
                source=target.source,
                row_number=target.row_number,
                target_id=target.target_id,
            )
        )

    raw_env = (target.environment or "").strip()
    norm_env = ""
    if not raw_env:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="missing_target_environment",
                message=f"Target {target.target_id!r} is missing required environment.",
                source=target.source,
                row_number=target.row_number,
                target_id=target.target_id,
            )
        )
    else:
        resolved_env = taxonomy.environment.resolve(raw_env)
        if resolved_env is None:
            expected_envs = [
                taxonomy.environment.label_for(k)
                for k in taxonomy.environment.canonical_keys()
            ]
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_environment",
                    message=(
                        f"Target {target.target_id!r} has unrecognized environment {raw_env!r}; "
                        f"expected one of {expected_envs}."
                    ),
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
            norm_env = raw_env.lower()
        else:
            norm_env = resolved_env

    eff_exposure: Tuple[str, ...] = ()
    eff_target_exp: Tuple[str, ...] = ()
    eff_comp_exp: Dict[str, Tuple[str, ...]] = dict(target.component_exposures)
    if target.raw_exposure:
        parsed_exp = parse_exposure_spec(target.raw_exposure)
        eff_exposure = parsed_exp.all_zones
        eff_target_exp = parsed_exp.target_zones
        eff_comp_exp = parsed_exp.component_zones
        for bad_tok in parsed_exp.invalid_tokens:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_exposure",
                    message=(
                        f"Target {target.target_id!r} has unrecognized exposure token {bad_tok!r}; "
                        f"expected one of {list(EXPOSURE_ZONES)} (optionally 'zone:component')."
                    ),
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
        if not eff_exposure and not parsed_exp.invalid_tokens:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="missing_target_exposure",
                    message=f"Target {target.target_id!r} is missing required exposure.",
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
    elif target.exposure:
        valid_zones: List[str] = []
        for z in target.exposure:
            rz = resolve_exposure_zone(z)
            if rz is None:
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="invalid_exposure",
                        message=(
                            f"Target {target.target_id!r} has unrecognized exposure token {z!r}; "
                            f"expected one of {list(EXPOSURE_ZONES)}."
                        ),
                        source=target.source,
                        row_number=target.row_number,
                        target_id=target.target_id,
                    )
                )
            else:
                valid_zones.append(rz)
        eff_exposure = sort_exposure_zones(valid_zones)
        eff_target_exp = sort_exposure_zones(target.target_exposures or eff_exposure)
    else:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="missing_target_exposure",
                message=f"Target {target.target_id!r} is missing required exposure.",
                source=target.source,
                row_number=target.row_number,
                target_id=target.target_id,
            )
        )

    raw_crit = (target.criticality or "").strip()
    norm_crit = ""
    if not raw_crit:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="missing_target_criticality",
                message=f"Target {target.target_id!r} is missing required criticality.",
                source=target.source,
                row_number=target.row_number,
                target_id=target.target_id,
            )
        )
    else:
        resolved_crit = taxonomy.criticality.resolve(raw_crit)
        if resolved_crit is None:
            expected_crits = [
                taxonomy.criticality.label_for(k)
                for k in taxonomy.criticality.canonical_keys()
            ]
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_criticality",
                    message=(
                        f"Target {target.target_id!r} has unrecognized criticality {raw_crit!r}; "
                        f"expected one of {expected_crits}."
                    ),
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
            norm_crit = raw_crit.lower()
        else:
            norm_crit = resolved_crit

    raw_dc = (target.data_classification or "").strip()
    norm_dc = ""
    if raw_dc:
        resolved_dc = taxonomy.data_classification.resolve(raw_dc)
        if resolved_dc is None:
            expected_dcs = [
                taxonomy.data_classification.label_for(k)
                for k in taxonomy.data_classification.canonical_keys()
            ]
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_data_classification",
                    message=(
                        f"Target {target.target_id!r} has unrecognized data_classification {raw_dc!r}; "
                        f"expected one of {expected_dcs}."
                    ),
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
            norm_dc = raw_dc.lower()
        else:
            norm_dc = resolved_dc

    raw_auth = (target.auth_boundary or "").strip()
    norm_auth = ""
    if raw_auth:
        resolved_auth = resolve_auth_boundary(raw_auth)
        if resolved_auth is None:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_auth_boundary",
                    message=(
                        f"Target {target.target_id!r} has unrecognized auth_boundary {raw_auth!r}; "
                        f"expected one of {list(AUTH_BOUNDARIES)}."
                    ),
                    source=target.source,
                    row_number=target.row_number,
                    target_id=target.target_id,
                )
            )
            norm_auth = raw_auth.lower()
        else:
            norm_auth = resolved_auth

    return replace(
        target,
        environment=norm_env,
        exposure=eff_exposure,
        target_exposures=eff_target_exp,
        component_exposures=eff_comp_exp,
        criticality=norm_crit,
        data_classification=norm_dc,
        auth_boundary=norm_auth,
    )


def _normalize_and_validate_item(
    item: ItemRecord,
    issues: List[ValidationIssue],
) -> ItemRecord:
    if item.item_type not in ITEM_TYPES:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="invalid_item_type",
                message=(
                    f"Item {item.item_id!r} has unrecognized item_type {item.item_type!r}; "
                    f"expected one of {sorted(ITEM_TYPES)}."
                ),
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    if item.severity not in SEVERITIES:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="invalid_severity",
                message=(
                    f"Item {item.item_id!r} has unrecognized severity {item.severity!r}; "
                    f"expected one of {list(SEVERITIES)}."
                ),
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    if item.raised_at is None:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="missing_raised_at",
                message=f"Item {item.item_id!r} is missing required raised_at date.",
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    if item.raised_at is not None and item.due_date is not None and item.due_date < item.raised_at:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="inconsistent_dates",
                message=(
                    f"Item {item.item_id!r} has due_date ({item.due_date.isoformat()}) "
                    f"earlier than raised_at ({item.raised_at.isoformat()})."
                ),
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    if item.cvss_score is not None and not (0.0 <= item.cvss_score <= 10.0):
        issues.append(
            ValidationIssue(
                severity="warning",
                code="invalid_cvss_score",
                message=f"Item {item.item_id!r} has out-of-range CVSS score {item.cvss_score!r} (expected 0..10).",
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    if item.epss is not None and not (0.0 <= item.epss <= 1.0):
        issues.append(
            ValidationIssue(
                severity="warning",
                code="invalid_epss",
                message=f"Item {item.item_id!r} has out-of-range EPSS {item.epss!r} (expected 0..1 or 0%..100%).",
                source=item.source,
                row_number=item.row_number,
                item_id=item.item_id,
            )
        )
    for cve in item.cve_ids:
        if not CVE_ID_RE.match(cve):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_cve_id",
                    message=f"Item {item.item_id!r} has malformed CVE identifier {cve!r}.",
                    source=item.source,
                    row_number=item.row_number,
                    item_id=item.item_id,
                )
            )
    raw_exploit = (item.exploit_maturity or "").strip()
    norm_exploit = ""
    if raw_exploit:
        resolved_exp = resolve_exploit_maturity(raw_exploit)
        if resolved_exp is None:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_exploit_maturity",
                    message=(
                        f"Item {item.item_id!r} has unrecognized exploit_maturity {raw_exploit!r}; "
                        f"expected one of {list(EXPLOIT_MATURITIES)}."
                    ),
                    source=item.source,
                    row_number=item.row_number,
                    item_id=item.item_id,
                )
            )
            norm_exploit = raw_exploit.lower()
        else:
            norm_exploit = resolved_exp

    return replace(item, exploit_maturity=norm_exploit)


def _match_target_exposures(
    item: ItemRecord,
    target: TargetRecord,
) -> List[Tuple[str, Optional[str]]]:
    """Return ``[(component_name, detected_version), ...]`` where *target* is exposed to *item*."""
    if not item.affected_components:
        return []

    comp_map = target.component_map
    matches: List[Tuple[str, Optional[str]]] = []
    for aff in item.affected_components:
        norm = aff.lower()
        specs = comp_map.get(norm)
        if not specs:
            continue
        expr = item.affected_version_map.get(norm) or item.affected_version_map.get("*") or ""
        for spec in specs:
            if version_matches_expression(spec.version, expr):
                matches.append((spec.name, spec.version))
    return matches


def _evaluate_exposure(
    *,
    key: Tuple[str, str, str],
    item: ItemRecord,
    target: TargetRecord,
    component: str,
    detected_version: Optional[str],
    remediation: Optional[RemediationRecord],
    is_implied: bool,
    today: datetime.date,
    grace_days: int,
    period_ctx: Optional[ResolutionContext],
    period_index: Dict[str, Window],
    calendars_configured: bool,
    taxonomy: TaxonomyConfig,
    priority_weights: Optional[Dict[str, Any]],
    issues: List[ValidationIssue],
) -> ResolvedExposure:
    status = "unpatched" if is_implied or remediation is None else remediation.status
    state_bucket = "closed" if status in CLOSED_STATUSES else "open"

    started_at = remediation.started_at if remediation else None
    resolved_at = remediation.resolved_at if remediation else None
    planned_pi = remediation.planned_pi if remediation else ""
    planned_sprint = remediation.planned_sprint if remediation else ""
    planned_date = remediation.planned_date if remediation else None

    src_label = remediation.source if remediation else item.source
    src_row = remediation.row_number if remediation else item.row_number

    # Lifecycle date checks
    if remediation is not None:
        if state_bucket == "closed" and resolved_at is None:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="missing_resolved_at",
                    message=(
                        f"Closed remediation ({item.item_id}, {target.target_id}, status={status!r}) "
                        "is missing resolved_at."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )
        if state_bucket == "open" and resolved_at is not None:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="open_item_has_resolved_at",
                    message=(
                        f"Open remediation ({item.item_id}, {target.target_id}, status={status!r}) "
                        f"unexpectedly sets resolved_at={resolved_at.isoformat()}."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )
        if resolved_at is not None and item.raised_at is not None and resolved_at < item.raised_at:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="inconsistent_dates",
                    message=(
                        f"Remediation ({item.item_id}, {target.target_id}) resolved_at "
                        f"({resolved_at.isoformat()}) is earlier than raised_at ({item.raised_at.isoformat()})."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )
        if resolved_at is not None and started_at is not None and resolved_at < started_at:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="inconsistent_dates",
                    message=(
                        f"Remediation ({item.item_id}, {target.target_id}) resolved_at "
                        f"({resolved_at.isoformat()}) is earlier than started_at ({started_at.isoformat()})."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )

    planned_window, planned_source, unresolved = resolve_planned_window(
        planned_pi,
        planned_sprint,
        planned_date,
        ctx=period_ctx,
        name_index=period_index,
    )

    if state_bucket == "open" and unresolved and (calendars_configured or bool(period_index)):
        # Only warn on the finally-needed tokens if no PI/sprint window resolved
        if planned_source == "" or (planned_sprint and planned_source == "pi"):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="unknown_period",
                    message=(
                        f"Remediation ({item.item_id}, {target.target_id}) references unknown "
                        f"PI/sprint token(s): {', '.join(unresolved)}."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )

    time_to_fix_days: Optional[int] = None
    active_days: Optional[int] = None
    if state_bucket == "closed" and resolved_at is not None:
        if item.raised_at is not None:
            diff = (resolved_at - item.raised_at).days
            if diff >= 0:
                time_to_fix_days = diff
        if started_at is not None:
            act_diff = (resolved_at - started_at).days
            if act_diff >= 0:
                active_days = act_diff

    open_age_days: Optional[int] = None
    overdue_reasons: List[str] = []
    is_unplanned = False
    is_unplanned_past_grace = False

    if state_bucket == "open":
        if item.raised_at is not None:
            open_age_days = max(0, (today - item.raised_at).days)

        if item.due_date is not None and today > item.due_date:
            overdue_reasons.append(f"past due_date {item.due_date.isoformat()}")
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="overdue_due_date",
                    message=(
                        f"Open finding ({item.item_id}, {target.target_id}) is past due_date "
                        f"{item.due_date.isoformat()}."
                    ),
                    source=src_label,
                    row_number=src_row,
                    item_id=item.item_id,
                    target_id=target.target_id,
                )
            )

        if planned_window is not None and today > planned_window[1]:
            if planned_source in ("pi", "sprint"):
                overdue_reasons.append(
                    f"past planned {planned_source} end {planned_window[1].isoformat()}"
                )
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="overdue_planned_period",
                        message=(
                            f"Open finding ({item.item_id}, {target.target_id}) slipped past planned "
                            f"{planned_source} end ({planned_window[1].isoformat()})."
                        ),
                        source=src_label,
                        row_number=src_row,
                        item_id=item.item_id,
                        target_id=target.target_id,
                    )
                )
            elif planned_source == "date":
                overdue_reasons.append(f"past planned_date {planned_window[1].isoformat()}")
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="overdue_planned_date",
                        message=(
                            f"Open finding ({item.item_id}, {target.target_id}) slipped past "
                            f"planned_date ({planned_window[1].isoformat()})."
                        ),
                        source=src_label,
                        row_number=src_row,
                        item_id=item.item_id,
                        target_id=target.target_id,
                    )
                )

        has_plan = bool(planned_pi or planned_sprint or planned_date is not None)
        if not has_plan:
            is_unplanned = True
            if open_age_days is not None and open_age_days > grace_days:
                is_unplanned_past_grace = True
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="unplanned_open_item",
                        message=(
                            f"Open finding ({item.item_id}, {target.target_id}) has no planned_pi, "
                            f"planned_sprint, or planned_date after {open_age_days}d (grace {grace_days}d)."
                        ),
                        source=src_label,
                        row_number=src_row,
                        item_id=item.item_id,
                        target_id=target.target_id,
                    )
                )

    eff_zones, max_exp, is_inet = resolve_effective_exposure(target, component)
    eff_ctrl = remediation.compensating_control if remediation else ""
    eff_reach = remediation.reachability if remediation else ""
    prio = compute_priority(
        item=item,
        target=target,
        effective_exposure=eff_zones,
        max_exposure=max_exp,
        is_internet_facing=is_inet,
        is_network_bridge=target.is_network_bridge,
        compensating_control=eff_ctrl,
        reachability=eff_reach,
        is_open=(state_bucket == "open"),
        is_overdue=bool(overdue_reasons),
        taxonomy=taxonomy,
        weights=priority_weights,
    )

    crit_label = taxonomy.criticality.label_for(target.criticality) if target.criticality else ""
    env_label = taxonomy.environment.label_for(target.environment) if target.environment else ""
    dc_label = (
        taxonomy.data_classification.label_for(target.data_classification)
        if target.data_classification
        else ""
    )

    return ResolvedExposure(
        key=key,
        item=item,
        target=target,
        component=component,
        detected_version=detected_version,
        remediation=remediation,
        is_implied=is_implied,
        status=status,
        state_bucket=state_bucket,
        current_version=(remediation.current_version if remediation else "") or (detected_version or ""),
        remediation_type=remediation.remediation_type if remediation else "",
        reported_by=remediation.reported_by if remediation else "",
        started_at=started_at,
        resolved_at=resolved_at,
        planned_pi=planned_pi,
        planned_sprint=planned_sprint,
        planned_date=planned_date,
        planned_window=planned_window,
        planned_source=planned_source,
        ticket=remediation.ticket if remediation else "",
        notes=remediation.notes if remediation else "",
        time_to_fix_days=time_to_fix_days,
        active_days=active_days,
        open_age_days=open_age_days,
        is_overdue=bool(overdue_reasons),
        overdue_reasons=tuple(overdue_reasons),
        is_unplanned=is_unplanned,
        is_unplanned_past_grace=is_unplanned_past_grace,
        exposure=eff_zones,
        max_exposure=max_exp,
        is_internet_facing=is_inet,
        is_network_bridge=target.is_network_bridge,
        priority=prio.priority,
        priority_label=prio.priority_label,
        priority_score=prio.score,
        base_priority_score=prio.base_score,
        priority_rank=prio.priority_rank,
        priority_reasons=prio.reasons,
        criticality_label=crit_label,
        environment_label=env_label,
        data_classification_label=dc_label,
        compensating_control=eff_ctrl,
        reachability=eff_reach,
        cvss_network_vector=prio.cvss_network_vector,
        cvss_zero_click_unauth=prio.cvss_zero_click_unauth,
    )


def build_dataset(
    loaded: LoadedTables,
    *,
    today: Optional[datetime.date] = None,
    grace_days: int = 14,
    period_ctx: Optional[ResolutionContext] = None,
    period_index: Optional[Dict[str, Window]] = None,
    period_entries: Optional[List[Tuple[str, datetime.date, datetime.date, str]]] = None,
    taxonomy: Optional[TaxonomyConfig] = None,
    priority_weights: Optional[Dict[str, Any]] = None,
) -> SecopsDataset:
    """Validate records, deduplicate remediations, synthesize implied exposures, and evaluate metrics."""
    eff_today = today or datetime.date.today()
    eff_taxonomy = taxonomy or TaxonomyConfig.default()
    issues: List[ValidationIssue] = list(loaded.issues)
    p_index = period_index or {}
    calendars_configured = bool(((period_ctx.config if period_ctx else None) or {}).get("period_calendars"))

    targets_by_id: Dict[str, TargetRecord] = {}
    for target in loaded.targets:
        norm_target = _normalize_and_validate_target(target, eff_taxonomy, issues)
        targets_by_id[norm_target.target_id] = norm_target

    items_by_id: Dict[str, ItemRecord] = {}
    for item in loaded.items:
        norm_item = _normalize_and_validate_item(item, issues)
        items_by_id[norm_item.item_id] = norm_item

    # Validate & deduplicate remediations: key = (item_id, target_id, component.lower())
    deduped_rems: Dict[Tuple[str, str, str], RemediationRecord] = {}
    for rem in loaded.remediations:
        if rem.item_id not in items_by_id:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="broken_item_link",
                    message=f"Remediation references unknown item_id {rem.item_id!r}.",
                    source=rem.source,
                    row_number=rem.row_number,
                    item_id=rem.item_id,
                    target_id=rem.target_id,
                )
            )
            continue
        if rem.target_id not in targets_by_id:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="broken_target_link",
                    message=f"Remediation references unknown target_id {rem.target_id!r}.",
                    source=rem.source,
                    row_number=rem.row_number,
                    item_id=rem.item_id,
                    target_id=rem.target_id,
                )
            )
            continue
        if rem.status not in ALL_STATUSES:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_status",
                    message=(
                        f"Remediation ({rem.item_id}, {rem.target_id}) has unrecognized status "
                        f"{rem.status!r}; expected one of {sorted(ALL_STATUSES)}."
                    ),
                    source=rem.source,
                    row_number=rem.row_number,
                    item_id=rem.item_id,
                    target_id=rem.target_id,
                )
            )
            continue
        if rem.remediation_type and rem.remediation_type not in REMEDIATION_TYPES:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="invalid_remediation_type",
                    message=(
                        f"Remediation ({rem.item_id}, {rem.target_id}) has unrecognized "
                        f"remediation_type {rem.remediation_type!r}."
                    ),
                    source=rem.source,
                    row_number=rem.row_number,
                    item_id=rem.item_id,
                    target_id=rem.target_id,
                )
            )

        raw_ctrl = (rem.compensating_control or "").strip()
        norm_ctrl = ""
        if raw_ctrl:
            resolved_ctrl = resolve_compensating_control(raw_ctrl)
            if resolved_ctrl is None:
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="invalid_compensating_control",
                        message=(
                            f"Remediation ({rem.item_id}, {rem.target_id}) has unrecognized "
                            f"compensating_control {raw_ctrl!r}; expected one of {list(COMPENSATING_CONTROLS)}."
                        ),
                        source=rem.source,
                        row_number=rem.row_number,
                        item_id=rem.item_id,
                        target_id=rem.target_id,
                    )
                )
                norm_ctrl = raw_ctrl.lower()
            else:
                norm_ctrl = resolved_ctrl

        raw_reach = (rem.reachability or "").strip()
        norm_reach = ""
        if raw_reach:
            resolved_reach = resolve_reachability(raw_reach)
            if resolved_reach is None:
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="invalid_reachability",
                        message=(
                            f"Remediation ({rem.item_id}, {rem.target_id}) has unrecognized "
                            f"reachability {raw_reach!r}; expected one of {list(REACHABILITIES)}."
                        ),
                        source=rem.source,
                        row_number=rem.row_number,
                        item_id=rem.item_id,
                        target_id=rem.target_id,
                    )
                )
                norm_reach = raw_reach.lower()
            else:
                norm_reach = resolved_reach

        norm_rem = replace(rem, compensating_control=norm_ctrl, reachability=norm_reach)
        rkey = norm_rem.key
        if rkey in deduped_rems:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="duplicate_remediation_key",
                    message=(
                        f"Duplicate remediation key {rkey!r}; keeping last row (line {norm_rem.row_number})."
                    ),
                    source=norm_rem.source,
                    row_number=norm_rem.row_number,
                    item_id=norm_rem.item_id,
                    target_id=norm_rem.target_id,
                )
            )
        deduped_rems[rkey] = norm_rem

    exposures: List[ResolvedExposure] = []
    covered_target_wide = set()      # (item_id, target_id)
    covered_component = set()        # (item_id, target_id, component_norm)

    for rkey, rem in deduped_rems.items():
        item = items_by_id[rem.item_id]
        target = targets_by_id[rem.target_id]
        comp_display = rem.component
        det_ver: Optional[str] = None
        if rem.component:
            specs = target.component_map.get(rem.component.strip().lower(), [])
            if specs:
                comp_display = specs[0].name
                det_ver = specs[0].version
            covered_component.add((rem.item_id, rem.target_id, rem.component.strip().lower()))
        else:
            # Target-level remediation covers matching components
            matched = _match_target_exposures(item, target)
            if matched:
                comp_display = ", ".join(dict.fromkeys(m[0] for m in matched))
                det_ver = matched[0][1]
            elif item.affected_components:
                comp_display = ", ".join(item.affected_components)
            covered_target_wide.add((rem.item_id, rem.target_id))

        exposures.append(
            _evaluate_exposure(
                key=rkey,
                item=item,
                target=target,
                component=comp_display,
                detected_version=det_ver,
                remediation=rem,
                is_implied=False,
                today=eff_today,
                grace_days=grace_days,
                period_ctx=period_ctx,
                period_index=p_index,
                calendars_configured=calendars_configured,
                taxonomy=eff_taxonomy,
                priority_weights=priority_weights,
                issues=issues,
            )
        )

    # Synthesize implied open rows for exposed (item, target, component) without explicit remediation
    for item in loaded.items:
        if item.item_id not in items_by_id:
            continue
        item_obj = items_by_id[item.item_id]
        for target in loaded.targets:
            target_obj = targets_by_id.get(target.target_id)
            if target_obj is None:
                continue
            if (item_obj.item_id, target_obj.target_id) in covered_target_wide:
                continue
            matched = _match_target_exposures(item_obj, target_obj)
            seen_comp_for_pair = set()
            for comp_name, det_ver in matched:
                comp_norm = comp_name.lower()
                if comp_norm in seen_comp_for_pair:
                    continue
                seen_comp_for_pair.add(comp_norm)
                if (item_obj.item_id, target_obj.target_id, comp_norm) in covered_component:
                    continue
                imp_key = (item_obj.item_id, target_obj.target_id, comp_norm)
                exposures.append(
                    _evaluate_exposure(
                        key=imp_key,
                        item=item_obj,
                        target=target_obj,
                        component=comp_name,
                        detected_version=det_ver,
                        remediation=None,
                        is_implied=True,
                        today=eff_today,
                        grace_days=grace_days,
                        period_ctx=period_ctx,
                        period_index=p_index,
                        calendars_configured=calendars_configured,
                        taxonomy=eff_taxonomy,
                        priority_weights=priority_weights,
                        issues=issues,
                    )
                )

    return SecopsDataset(
        targets=targets_by_id,
        items=items_by_id,
        remediations=list(deduped_rems.values()),
        exposures=exposures,
        issues=issues,
        today=eff_today,
        source_files=loaded.source_files,
        period_entries=list(period_entries or ()),
        taxonomy=eff_taxonomy,
    )


def _split_filter_tokens(raw: str) -> Tuple[List[str], List[str]]:
    """Split comma/whitespace filter expression into ``(include, exclude)`` lowercased tokens."""
    inc: List[str] = []
    exc: List[str] = []
    for tok in re.split(r"[,;]+", raw or ""):
        clean = tok.strip().lower()
        if not clean:
            continue
        if clean.startswith(("!", "~")):
            val = clean[1:].strip()
            if val:
                exc.append(val)
        else:
            inc.append(clean)
    return inc, exc


def _matches_token_filter(values: Iterable[str], raw_filter: str) -> bool:
    inc, exc = _split_filter_tokens(raw_filter)
    norm_vals = [v.strip().lower() for v in values if v and v.strip()]
    if exc and any(v in exc for v in norm_vals):
        return False
    if inc:
        return any(v in inc for v in norm_vals)
    return True


def _matches_taxonomy_filter(
    canonical_val: str,
    raw_filter: str,
    tax_map: TaxonomyMap,
) -> bool:
    inc, exc = _split_filter_tokens(raw_filter)
    canon_low = (canonical_val or "").strip().lower()
    if not canon_low:
        return not inc
    label_low = tax_map.label_for(canon_low).strip().lower()
    norm_inc = [tax_map.resolve(tok) or tok for tok in inc]
    norm_exc = [tax_map.resolve(tok) or tok for tok in exc]
    if norm_exc and (canon_low in norm_exc or label_low in norm_exc):
        return False
    if norm_inc:
        return canon_low in norm_inc or label_low in norm_inc
    return True


def _matches_alias_filter(
    values: Iterable[str],
    raw_filter: str,
    resolver: Callable[[Optional[str]], Optional[str]],
) -> bool:
    inc, exc = _split_filter_tokens(raw_filter)
    norm_vals = [
        (resolver(v) or v.strip().lower())
        for v in values
        if v and v.strip()
    ]
    norm_inc = [resolver(tok) or tok for tok in inc]
    norm_exc = [resolver(tok) or tok for tok in exc]
    if norm_exc and any(v in norm_exc for v in norm_vals):
        return False
    if norm_inc:
        return any(v in norm_inc for v in norm_vals)
    return True


def _get_filter(flt: Dict[str, Optional[str]], *keys: str) -> Optional[str]:
    for k in keys:
        val = flt.get(k)
        if val is not None and str(val).strip():
            return str(val)
    return None


def _parse_bool_filter(raw: Optional[str]) -> Optional[bool]:
    if raw is None or not str(raw).strip():
        return None
    low = str(raw).strip().lower()
    if low in ("true", "yes", "1", "only"):
        return True
    if low in ("false", "no", "0", "exclude"):
        return False
    return None


def _exposure_query_namespace(
    exp: ResolvedExposure,
    *,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> Dict[str, Any]:
    tax = taxonomy or TaxonomyConfig.default()
    return {
        "item_id": exp.item.item_id,
        "item_type": exp.item.item_type,
        "type": exp.item.item_type,
        "title": exp.item.title,
        "severity": exp.item.severity,
        "target_id": exp.target.target_id,
        "target_name": exp.target.target_name,
        "team": exp.target.team,
        "value_stream": exp.target.value_stream,
        "art": exp.target.art,
        "environment": exp.target.environment,
        "environment_label": exp.environment_label,
        "env": exp.target.environment,
        "exposure": list(exp.exposure),
        "max_exposure": exp.max_exposure,
        "is_internet_facing": exp.is_internet_facing,
        "internet_facing": exp.is_internet_facing,
        "is_network_bridge": exp.is_network_bridge,
        "criticality": exp.target.criticality,
        "criticality_label": exp.criticality_label,
        "criticality_rank": tax.criticality.rank_for(exp.target.criticality),
        "data_classification": exp.target.data_classification,
        "data_classification_label": exp.data_classification_label,
        "auth_boundary": exp.target.auth_boundary,
        "compliance": list(exp.target.compliance),
        "exploit_maturity": exp.item.exploit_maturity,
        "cvss_network_vector": exp.cvss_network_vector,
        "cvss_zero_click_unauth": exp.cvss_zero_click_unauth,
        "compensating_control": exp.compensating_control,
        "reachability": exp.reachability,
        "priority": exp.priority,
        "priority_label": exp.priority_label,
        "priority_score": exp.priority_score,
        "priority_rank": exp.priority_rank,
        "priority_reasons": list(exp.priority_reasons),
        "component": exp.component,
        "detected_version": exp.detected_version or "",
        "status": exp.status,
        "state": exp.state_bucket,
        "is_implied": exp.is_implied,
        "is_overdue": exp.is_overdue,
        "is_unplanned": exp.is_unplanned,
        "is_active_incident": exp.is_active_incident,
        "kev": exp.item.kev,
        "cvss_score": exp.item.cvss_score,
        "epss": exp.item.epss,
        "cve_ids": list(exp.item.cve_ids),
        "cwe": list(exp.item.cwe),
        "tags": list(exp.item.tags),
        "planned_pi": exp.planned_pi,
        "planned_sprint": exp.planned_sprint,
        "planned_date": exp.planned_date.isoformat() if exp.planned_date else "",
        "raised_at": exp.item.raised_at.isoformat() if exp.item.raised_at else "",
        "due_date": exp.item.due_date.isoformat() if exp.item.due_date else "",
        "resolved_at": exp.resolved_at.isoformat() if exp.resolved_at else "",
        "time_to_fix_days": exp.time_to_fix_days,
        "active_days": exp.active_days,
        "open_age_days": exp.open_age_days,
        "owner_team": exp.item.owner_team,
        "ticket": exp.ticket,
    }


def filter_exposures(
    exposures: Sequence[ResolvedExposure],
    filters: Optional[Dict[str, Optional[str]]] = None,
    *,
    query_expr: Optional[str] = None,
    custom_functions: Optional[Dict[str, Callable]] = None,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[ResolvedExposure]:
    """Filter exposures by directive options and optional restricted AST ``:query:``."""
    flt = filters or {}
    tax = taxonomy or TaxonomyConfig.default()

    kev_flag = _parse_bool_filter(_get_filter(flt, "kev"))
    overdue_flag = _parse_bool_filter(_get_filter(flt, "overdue"))
    implied_flag = _parse_bool_filter(_get_filter(flt, "implied"))
    internet_flag = _parse_bool_filter(
        _get_filter(flt, "internet_facing", "internet-facing")
    )
    bridge_flag = _parse_bool_filter(
        _get_filter(flt, "bridge", "network_bridge", "is_network_bridge")
    )

    f_type = _get_filter(flt, "type")
    f_state = _get_filter(flt, "state")
    f_team = _get_filter(flt, "team")
    f_vs = _get_filter(flt, "value_stream", "value-stream", "vs")
    f_art = _get_filter(flt, "art")
    f_env = _get_filter(flt, "env", "environment")
    f_exposure = _get_filter(flt, "exposure")
    f_criticality = _get_filter(flt, "criticality")
    f_priority = _get_filter(flt, "priority")
    f_data_class = _get_filter(flt, "data_classification", "data-classification")
    f_auth = _get_filter(flt, "auth_boundary", "auth-boundary")
    f_compliance = _get_filter(flt, "compliance")
    f_exploit = _get_filter(flt, "exploit_maturity", "exploit-maturity")
    f_control = _get_filter(flt, "compensating_control", "compensating-control")
    f_reachability = _get_filter(flt, "reachability")
    f_component = _get_filter(flt, "component")
    f_target = _get_filter(flt, "target")
    f_severity = _get_filter(flt, "severity")
    f_pi = _get_filter(flt, "pi")
    f_sprint = _get_filter(flt, "sprint")
    f_cve = _get_filter(flt, "cve")

    out: List[ResolvedExposure] = []
    for exp in exposures:
        if f_type and not _matches_alias_filter([exp.item.item_type], f_type, resolve_item_type):
            continue
        if f_state:
            # Matches either bucket ('open'/'closed') OR explicit remediation status
            if not _matches_token_filter([exp.state_bucket, exp.status], f_state):
                continue
        if f_team and not _matches_token_filter([exp.target.team], f_team):
            continue
        if f_vs and not _matches_token_filter([exp.target.value_stream], f_vs):
            continue
        if f_art and not _matches_token_filter([exp.target.art], f_art):
            continue
        if f_env and not _matches_taxonomy_filter(
            exp.target.environment, f_env, tax.environment
        ):
            continue
        if f_exposure and not _matches_alias_filter(
            exp.exposure, f_exposure, resolve_exposure_zone
        ):
            continue
        if internet_flag is not None and exp.is_internet_facing != internet_flag:
            continue
        if bridge_flag is not None and exp.is_network_bridge != bridge_flag:
            continue
        if f_criticality and not _matches_taxonomy_filter(
            exp.target.criticality, f_criticality, tax.criticality
        ):
            continue
        if f_priority and not _matches_taxonomy_filter(
            exp.priority, f_priority, tax.priority
        ):
            continue
        if f_data_class and not _matches_taxonomy_filter(
            exp.target.data_classification, f_data_class, tax.data_classification
        ):
            continue
        if f_auth and not _matches_alias_filter(
            [exp.target.auth_boundary], f_auth, resolve_auth_boundary
        ):
            continue
        if f_compliance and not _matches_token_filter(
            exp.target.compliance, f_compliance
        ):
            continue
        if f_exploit and not _matches_alias_filter(
            [exp.item.exploit_maturity], f_exploit, resolve_exploit_maturity
        ):
            continue
        if f_control and not _matches_alias_filter(
            [exp.compensating_control], f_control, resolve_compensating_control
        ):
            continue
        if f_reachability and not _matches_alias_filter(
            [exp.reachability], f_reachability, resolve_reachability
        ):
            continue
        if f_component:
            comp_candidates = [exp.component] + [c.name for c in exp.target.components]
            if not _matches_token_filter(comp_candidates, f_component):
                continue
        if f_target and not _matches_token_filter(
            [exp.target.target_id, exp.target.target_name], f_target
        ):
            continue
        if f_severity and not _matches_token_filter([exp.item.severity], f_severity):
            continue
        if f_pi and not _matches_token_filter([exp.planned_pi], f_pi):
            continue
        if f_sprint and not _matches_token_filter([exp.planned_sprint], f_sprint):
            continue
        if f_cve:
            if not _matches_token_filter(
                list(exp.item.cve_ids) + [exp.item.item_id], f_cve
            ):
                continue
        if kev_flag is not None and exp.item.kev != kev_flag:
            continue
        if overdue_flag is not None and exp.is_overdue != overdue_flag:
            continue
        if implied_flag is not None and exp.is_implied != implied_flag:
            continue
        if query_expr:
            ns = _exposure_query_namespace(exp, taxonomy=tax)
            ns["match"] = safe_match
            if custom_functions:
                ns.update(custom_functions)
            if not evaluate_query(query_expr, ns):
                continue
        out.append(exp)
    return out


def sort_exposures(
    exposures: Sequence[ResolvedExposure],
    sort_by: Optional[str] = None,
    *,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[ResolvedExposure]:
    """Sort exposures deterministically by risk priority / internet exposure or explicit ``:sort:`` fields."""
    if not sort_by:
        return sorted(
            exposures,
            key=lambda e: (
                0 if e.state_bucket == "open" else 1,
                -e.priority_score,
                0 if e.is_active_incident else 1,
                0 if e.is_overdue else 1,
                0 if e.is_internet_facing else 1,
                0 if e.item.kev else 1,
                -SEVERITY_RANK.get(e.item.severity, 0),
                -(e.item.cvss_score or 0.0),
                e.item.raised_at or datetime.date.max,
                e.item.item_id,
                e.target.target_id,
                e.component,
            ),
        )

    tax = taxonomy or TaxonomyConfig.default()
    result = list(exposures)
    specs = [s.strip() for s in re.split(r"[,;]+", sort_by) if s.strip()]
    for spec in reversed(specs):
        desc = False
        field_name = spec.lower()
        if field_name.startswith("-"):
            desc = True
            field_name = field_name[1:].strip()
        elif ":" in field_name:
            field_name, order = field_name.split(":", 1)
            field_name = field_name.strip()
            desc = order.strip().lower() in ("desc", "descending")

        def _key(exp: ResolvedExposure, fn: str = field_name) -> Any:
            if fn in ("priority", "prio", "ssvc"):
                return (exp.priority_rank, exp.priority_score)
            if fn in ("priority_score", "score", "risk_score"):
                return exp.priority_score
            if fn in ("internet_facing", "internet-facing", "internet"):
                return 1 if exp.is_internet_facing else 0
            if fn in ("bridge", "network_bridge", "is_network_bridge"):
                return 1 if exp.is_network_bridge else 0
            if fn == "exposure":
                return (
                    EXPOSURE_RANK.get(exp.max_exposure, 0),
                    1 if exp.is_network_bridge else 0,
                )
            if fn in ("criticality", "crit"):
                return tax.criticality.rank_for(exp.target.criticality)
            if fn in ("data_classification", "data-classification", "data_class"):
                return tax.data_classification.rank_for(exp.target.data_classification)
            if fn in ("auth_boundary", "auth-boundary", "auth"):
                return {
                    "unauthenticated": 4,
                    "customer_auth": 3,
                    "corp_sso": 2,
                    "privileged": 1,
                }.get(exp.target.auth_boundary, 0)
            if fn in ("exploit_maturity", "exploit-maturity", "exploit"):
                return {"active": 4, "poc": 3, "unproven": 2, "none": 1}.get(
                    exp.item.exploit_maturity, 0
                )
            if fn in ("compensating_control", "compensating-control", "control"):
                return {"strong": 3, "partial": 2, "none": 1}.get(
                    exp.compensating_control, 0
                )
            if fn == "reachability":
                return {"verified": 3, "assumed": 2, "unreachable": 1}.get(
                    exp.reachability, 0
                )
            if fn == "severity":
                return SEVERITY_RANK.get(exp.item.severity, 0)
            if fn in ("ttf", "time_to_fix", "time_to_fix_days"):
                return exp.time_to_fix_days if exp.time_to_fix_days is not None else -1
            if fn == "cvss":
                return exp.item.cvss_score if exp.item.cvss_score is not None else -1.0
            if fn == "epss":
                return exp.item.epss if exp.item.epss is not None else -1.0
            if fn == "kev":
                return 1 if exp.item.kev else 0
            if fn in ("age", "open_age_days"):
                return exp.open_age_days if exp.open_age_days is not None else -1
            if fn in ("active", "active_days"):
                return exp.active_days if exp.active_days is not None else -1
            if fn == "raised_at":
                return exp.item.raised_at or datetime.date.min
            if fn == "resolved_at":
                return exp.resolved_at or datetime.date.min
            if fn == "due_date":
                return exp.item.due_date or datetime.date.max
            if fn == "team":
                return exp.target.team.lower()
            if fn in ("value_stream", "value-stream", "vs"):
                return exp.target.value_stream.lower()
            if fn == "art":
                return exp.target.art.lower()
            if fn in ("target", "target_name"):
                return exp.target.target_name.lower()
            if fn == "item_id":
                return exp.item.item_id.lower()
            if fn == "status":
                return exp.status
            if fn == "state":
                return exp.state_bucket
            if fn in ("env", "environment"):
                return (exp.environment_label or exp.target.environment).lower()
            return str(getattr(exp, fn, "")).lower()

        result.sort(key=_key, reverse=desc)
    return result


def group_label_for(exp: ResolvedExposure, group_by: str) -> str:
    """Return the grouping key label for *exp* according to *group_by*."""
    gb = (group_by or "none").strip().lower()
    if gb == "team":
        return exp.target.team or "Unassigned"
    if gb in ("value_stream", "value-stream", "vs"):
        return exp.target.value_stream or "Unassigned"
    if gb == "art":
        return exp.target.art or "Unassigned"
    if gb == "target":
        return f"{exp.target.target_name} ({exp.target.target_id})"
    if gb == "item":
        return f"{exp.item.item_id}: {exp.item.title}"
    if gb == "severity":
        return exp.item.severity.upper() if exp.item.severity else "UNKNOWN"
    if gb in ("priority", "prio", "ssvc"):
        return exp.priority_label or exp.priority or "Unspecified"
    if gb == "exposure":
        return ", ".join(exp.exposure) if exp.exposure else "Unspecified"
    if gb in ("internet_facing", "internet-facing", "internet"):
        return "Internet-Facing" if exp.is_internet_facing else "Non-Internet"
    if gb in ("criticality", "crit"):
        return exp.criticality_label or exp.target.criticality or "Unspecified"
    if gb in ("data_classification", "data-classification", "data_class"):
        return exp.data_classification_label or exp.target.data_classification or "Unspecified"
    if gb in ("auth_boundary", "auth-boundary", "auth"):
        return exp.target.auth_boundary or "Unspecified"
    if gb in ("exploit_maturity", "exploit-maturity", "exploit"):
        return exp.item.exploit_maturity or "Unspecified"
    if gb == "pi":
        if exp.planned_pi and exp.planned_sprint:
            return f"{exp.planned_pi} / {exp.planned_sprint}"
        if exp.planned_pi:
            return exp.planned_pi
        if exp.planned_sprint:
            return exp.planned_sprint
        if exp.planned_date is not None:
            return exp.planned_date.isoformat()
        return "Unplanned" if exp.state_bucket == "open" else "Closed (No PI)"
    if gb in ("env", "environment"):
        return exp.environment_label or exp.target.environment or "Unspecified"
    if gb in ("type-kev", "type_kev", "cve-kev", "cve_kev", "category"):
        return finding_category_label(exp.item)
    if gb == "kev":
        return "KEV" if exp.item.kev else "Non-KEV"
    if gb == "status":
        return exp.status or "unknown"
    if gb in ("type", "item_type"):
        return item_type_label(exp.item.item_type)
    return "All Findings"


def group_exposures(
    exposures: Sequence[ResolvedExposure],
    group_by: str = "none",
    *,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[Tuple[str, List[ResolvedExposure]]]:
    """Group *exposures* preserving meaningful order."""
    gb = (group_by or "none").strip().lower()
    if gb in ("", "none"):
        return [("All Findings", list(exposures))]

    tax = taxonomy or TaxonomyConfig.default()
    buckets: Dict[str, List[ResolvedExposure]] = {}
    for exp in exposures:
        label = group_label_for(exp, gb)
        buckets.setdefault(label, []).append(exp)

    if gb == "severity":
        ordered = [s.upper() for s in SEVERITIES if s.upper() in buckets]
        extra = [k for k in sorted(buckets) if k not in ordered]
        return [(k, buckets[k]) for k in (*ordered, *extra)]

    if gb in ("priority", "prio", "ssvc"):
        return sorted(
            buckets.items(),
            key=lambda kv: (-max(e.priority_rank for e in kv[1]), kv[0].lower()),
        )

    if gb == "exposure":
        return sorted(
            buckets.items(),
            key=lambda kv: (
                1 if kv[0] == "Unspecified" else 0,
                -EXPOSURE_RANK.get(kv[1][0].max_exposure, 0),
                0 if kv[1][0].is_network_bridge else 1,
                kv[0].lower(),
            ),
        )

    if gb in ("internet_facing", "internet-facing", "internet"):
        order_pref = {"Internet-Facing": 0, "Non-Internet": 1}
        return sorted(buckets.items(), key=lambda kv: (order_pref.get(kv[0], 2), kv[0]))

    if gb in ("criticality", "crit"):
        return sorted(
            buckets.items(),
            key=lambda kv: (
                1 if kv[0] == "Unspecified" else 0,
                -tax.criticality.rank_for(kv[1][0].target.criticality),
                kv[0].lower(),
            ),
        )

    if gb in ("data_classification", "data-classification", "data_class"):
        return sorted(
            buckets.items(),
            key=lambda kv: (
                1 if kv[0] == "Unspecified" else 0,
                -tax.data_classification.rank_for(kv[1][0].target.data_classification),
                kv[0].lower(),
            ),
        )

    if gb in ("type-kev", "type_kev", "cve-kev", "cve_kev", "category"):
        cat_order = {lbl: idx for idx, lbl in enumerate(CATEGORY_ORDER)}
        return sorted(buckets.items(), key=lambda kv: (cat_order.get(kv[0], 99), kv[0].lower()))

    if gb in ("type", "item_type"):
        type_order = {"Incident": 0, "CVE": 1, "Security Advisory": 2, "Bug Bounty": 3, "Risk": 4}
        return sorted(buckets.items(), key=lambda kv: (type_order.get(kv[0], 99), kv[0].lower()))

    if gb == "kev":
        kev_order = {"KEV": 0, "Non-KEV": 1}
        return sorted(buckets.items(), key=lambda kv: (kev_order.get(kv[0], 9), kv[0]))

    if gb == "status":
        st_order = {
            "in_progress": 0,
            "unpatched": 1,
            "patched": 2,
            "upgraded": 3,
            "mitigated": 4,
            "accepted": 5,
            "not_applicable": 6,
        }
        return sorted(buckets.items(), key=lambda kv: (st_order.get(kv[0], 99), kv[0].lower()))

    return [(k, buckets[k]) for k in sorted(buckets, key=lambda x: (x.startswith("Un"), x.lower()))]


def _percentile(sorted_vals: Sequence[int], q: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 1)


def _compute_group_metrics(name: str, exposures: Sequence[ResolvedExposure]) -> GroupMetrics:
    gm = GroupMetrics(name=name, total=len(exposures))
    ttf_vals: List[int] = []
    act_vals: List[int] = []
    open_ages: List[int] = []

    for exp in exposures:
        if exp.state_bucket == "open":
            gm.open_count += 1
            if exp.item.kev:
                gm.kev_open_count += 1
            if exp.is_internet_facing:
                gm.internet_open_count += 1
            if exp.is_network_bridge:
                gm.bridge_open_count += 1
            if exp.priority == "immediate":
                gm.immediate_open_count += 1
            elif exp.priority == "urgent":
                gm.urgent_open_count += 1
            if exp.is_active_incident:
                gm.active_incident_open_count += 1
            if exp.open_age_days is not None:
                open_ages.append(exp.open_age_days)
        else:
            gm.closed_count += 1

        if exp.is_implied:
            gm.implied_count += 1
        if exp.is_overdue:
            gm.overdue_count += 1
        if exp.is_unplanned:
            gm.unplanned_count += 1
        if exp.time_to_fix_days is not None:
            ttf_vals.append(exp.time_to_fix_days)
        if exp.active_days is not None:
            act_vals.append(exp.active_days)

        sev = exp.item.severity or "unknown"
        gm.by_severity[sev] = gm.by_severity.get(sev, 0) + 1
        gm.by_status[exp.status] = gm.by_status.get(exp.status, 0) + 1
        itype = exp.item.item_type or "unknown"
        gm.by_type[itype] = gm.by_type.get(itype, 0) + 1
        prio_key = exp.priority or "unknown"
        gm.by_priority[prio_key] = gm.by_priority.get(prio_key, 0) + 1
        for zone in (exp.exposure or ("unspecified",)):
            gm.by_exposure[zone] = gm.by_exposure.get(zone, 0) + 1

    if ttf_vals:
        ttf_sorted = sorted(ttf_vals)
        gm.ttf_count = len(ttf_sorted)
        gm.ttf_avg_days = round(statistics.mean(ttf_sorted), 1)
        gm.ttf_median_days = round(float(statistics.median(ttf_sorted)), 1)
        gm.ttf_min_days = ttf_sorted[0]
        gm.ttf_max_days = ttf_sorted[-1]
        gm.ttf_p90_days = _percentile(ttf_sorted, 0.9)

    if act_vals:
        gm.active_ttf_avg_days = round(statistics.mean(act_vals), 1)
        gm.active_ttf_median_days = round(float(statistics.median(act_vals)), 1)

    if open_ages:
        gm.open_age_avg_days = round(statistics.mean(open_ages), 1)
        gm.open_age_max_days = max(open_ages)

    return gm


def compute_summary_metrics(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    taxonomy: Optional[TaxonomyConfig] = None,
) -> SummaryMetrics:
    """Compute overall and per-group remediation metrics."""
    overall = _compute_group_metrics("Overall", exposures)
    gb = (group_by or "team").strip().lower()
    if gb in ("", "none"):
        groups = [overall]
    else:
        grouped = group_exposures(exposures, group_by=gb, taxonomy=taxonomy)
        groups = [_compute_group_metrics(label, items) for label, items in grouped]
    return SummaryMetrics(overall=overall, group_by=gb, groups=groups)


def compute_top_actions_per_team(
    exposures: Sequence[ResolvedExposure],
    *,
    top_n: int = 3,
    group_by: str = "team",
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[Tuple[str, List[ResolvedExposure]]]:
    """Return top-N highest-priority open exposures per group, ordered worst-first."""
    limit = max(1, int(top_n))
    open_exps = [e for e in exposures if e.state_bucket == "open"]
    if not open_exps:
        return []

    ordered = sort_exposures(open_exps, taxonomy=taxonomy)
    gb = (group_by or "team").strip().lower()
    buckets: Dict[str, List[ResolvedExposure]] = {}
    for exp in ordered:
        label = group_label_for(exp, gb)
        buckets.setdefault(label, []).append(exp)

    ranked_groups = sorted(
        buckets.items(),
        key=lambda kv: (
            -sum(1 for e in kv[1] if e.is_active_incident),
            -max(e.priority_score for e in kv[1]),
            -sum(1 for e in kv[1] if e.is_overdue),
            -len(kv[1]),
            kv[0].lower(),
        ),
    )
    return [(label, items[:limit]) for label, items in ranked_groups]


def compute_target_health(
    exposures: Sequence[ResolvedExposure],
    targets: Optional[Iterable[TargetRecord]] = None,
    *,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[TargetHealth]:
    """Compute side-by-side application/target health cards ordered worst-first."""
    tax = taxonomy or TaxonomyConfig.default()
    target_map: Dict[str, TargetRecord] = {}
    by_target: Dict[str, List[ResolvedExposure]] = {}

    if targets is not None:
        for tg in targets:
            target_map[tg.target_id] = tg
            by_target.setdefault(tg.target_id, [])

    for exp in exposures:
        tid = exp.target.target_id
        target_map[tid] = exp.target
        by_target.setdefault(tid, []).append(exp)

    health_list: List[TargetHealth] = []
    for tid, tg in target_map.items():
        exps = by_target.get(tid, [])
        open_exps = [e for e in exps if e.state_bucket == "open"]
        closed_cnt = len(exps) - len(open_exps)

        p0_cnt = sum(1 for e in open_exps if e.priority == "immediate")
        p1_cnt = sum(1 for e in open_exps if e.priority == "urgent")
        inc_cnt = sum(1 for e in open_exps if e.is_active_incident)
        ovd_cnt = sum(1 for e in open_exps if e.is_overdue)
        kev_cnt = sum(1 for e in open_exps if e.item.kev)

        if open_exps:
            worst = max(open_exps, key=lambda e: (e.priority_score, e.priority_rank))
            max_score = worst.priority_score
            max_prio = worst.priority
            max_prio_lbl = worst.priority_label
        else:
            max_score = 0
            max_prio = "defer"
            max_prio_lbl = tax.priority.label_for("defer")

        if not open_exps:
            posture = "Clean"
        else:
            parts: List[str] = []
            if inc_cnt:
                parts.append(f"{inc_cnt} Active Incident" + ("s" if inc_cnt > 1 else ""))
            if ovd_cnt:
                parts.append(f"{ovd_cnt} SLA Breach" + ("es" if ovd_cnt > 1 else ""))
            if p0_cnt:
                parts.append(f"{p0_cnt} P0")
            if p1_cnt:
                parts.append(f"{p1_cnt} P1")
            posture = " · ".join(parts) if parts else "Hardening only"

        crit_label = tax.criticality.label_for(tg.criticality) if tg.criticality else ""
        health_list.append(
            TargetHealth(
                target_id=tid,
                target_name=tg.target_name,
                value_stream=tg.value_stream,
                art=tg.art,
                team=tg.team,
                environment=tax.environment.label_for(tg.environment) if tg.environment else "",
                exposure=tg.exposure,
                is_internet_facing=tg.is_internet_facing,
                is_network_bridge=tg.is_network_bridge,
                criticality_label=crit_label,
                max_score=max_score,
                max_priority=max_prio,
                max_priority_label=max_prio_lbl,
                open_count=len(open_exps),
                closed_count=closed_cnt,
                p0_count=p0_cnt,
                p1_count=p1_cnt,
                active_incident_count=inc_cnt,
                overdue_count=ovd_cnt,
                kev_open_count=kev_cnt,
                posture_summary=posture,
            )
        )

    health_list.sort(
        key=lambda h: (
            -h.active_incident_count,
            -h.max_score,
            -h.overdue_count,
            -h.open_count,
            h.target_name.lower(),
            h.target_id,
        )
    )
    return health_list


def compute_active_findings(
    exposures: Sequence[ResolvedExposure],
    *,
    state_filter: Optional[str] = None,
    taxonomy: Optional[TaxonomyConfig] = None,
) -> List[ActiveFinding]:
    """Aggregate exposure rows into per-finding work items for the Active Findings dashboard."""
    tax = taxonomy or TaxonomyConfig.default()
    by_item: Dict[str, List[ResolvedExposure]] = {}
    for exp in exposures:
        by_item.setdefault(exp.item.item_id, []).append(exp)

    if state_filter is None or not str(state_filter).strip():
        state_tokens = {"open"}
    else:
        state_tokens = {
            tok.strip().lower()
            for tok in re.split(r"[,;]+", str(state_filter))
            if tok.strip()
        }

    findings: List[ActiveFinding] = []
    for _iid, grp in by_item.items():
        item = grp[0].item
        open_exps = [e for e in grp if e.state_bucket == "open"]
        closed_cnt = len(grp) - len(open_exps)
        in_prog_cnt = sum(1 for e in open_exps if e.status == "in_progress")
        unpatched_cnt = len(open_exps) - in_prog_cnt
        overdue_cnt = sum(1 for e in open_exps if e.is_overdue)
        implied_cnt = sum(1 for e in open_exps if e.is_implied)
        internet_cnt = sum(1 for e in open_exps if e.is_internet_facing)
        bridge_cnt = sum(1 for e in open_exps if e.is_network_bridge)

        if state_tokens and "all" not in state_tokens and "*" not in state_tokens:
            keep = (
                ("open" in state_tokens and len(open_exps) > 0)
                or ("closed" in state_tokens and len(open_exps) == 0 and closed_cnt > 0)
                or ("in_progress" in state_tokens and in_prog_cnt > 0)
                or ("unpatched" in state_tokens and unpatched_cnt > 0)
            )
            if not keep:
                continue

        if open_exps:
            worst = max(open_exps, key=lambda e: (e.priority_score, e.priority_rank))
            max_score = worst.priority_score
            max_prio = worst.priority
            max_prio_lbl = worst.priority_label or worst.priority
            max_prio_rank = worst.priority_rank
        else:
            max_score = 0
            max_prio = "defer"
            max_prio_lbl = tax.priority.label_for("defer")
            max_prio_rank = 1

        open_teams = tuple(sorted({e.target.team for e in open_exps if e.target.team}))
        open_arts = tuple(sorted({e.target.art for e in open_exps if e.target.art}))
        open_vs = tuple(sorted({e.target.value_stream for e in open_exps if e.target.value_stream}))
        open_targets = tuple(
            sorted(
                {
                    (e.target.target_name or e.target.target_id)
                    for e in open_exps
                    if (e.target.target_name or e.target.target_id)
                }
            )
        )
        planned_pis = tuple(sorted({e.planned_pi for e in open_exps if e.planned_pi}))
        planned_sprints = tuple(sorted({e.planned_sprint for e in open_exps if e.planned_sprint}))

        slots: List[str] = []
        seen_slots = set()
        for e in open_exps:
            if e.planned_pi and e.planned_sprint:
                lbl = f"{e.planned_pi} / {e.planned_sprint}"
            elif e.planned_pi:
                lbl = e.planned_pi
            elif e.planned_sprint:
                lbl = e.planned_sprint
            elif e.planned_date is not None:
                lbl = e.planned_date.isoformat()
            else:
                lbl = ""
            if lbl and lbl not in seen_slots:
                seen_slots.add(lbl)
                slots.append(lbl)
        if slots:
            planned_summary = ", ".join(slots[:3])
            if len(slots) > 3:
                planned_summary += f" (+{len(slots) - 3})"
        else:
            planned_summary = "Unplanned" if open_exps else "-"

        due_dates: List[datetime.date] = []
        if item.due_date is not None:
            due_dates.append(item.due_date)
        for e in open_exps:
            if e.planned_window is not None:
                due_dates.append(e.planned_window[1])
        earliest_due = min(due_dates) if due_dates else None

        open_ages = [e.open_age_days for e in open_exps if e.open_age_days is not None]
        max_open_age = max(open_ages) if open_ages else None
        work_state = "in_progress" if in_prog_cnt > 0 else ("unpatched" if open_exps else "closed")

        findings.append(
            ActiveFinding(
                item=item,
                category=finding_category_label(item),
                type_label=item_type_label(item.item_type),
                total_targets=len(grp),
                open_count=len(open_exps),
                in_progress_count=in_prog_cnt,
                unpatched_count=unpatched_cnt,
                closed_count=closed_cnt,
                overdue_count=overdue_cnt,
                implied_count=implied_cnt,
                internet_open_count=internet_cnt,
                bridge_open_count=bridge_cnt,
                max_score=max_score,
                max_priority=max_prio,
                max_priority_label=max_prio_lbl,
                max_priority_rank=max_prio_rank,
                open_teams=open_teams,
                open_arts=open_arts,
                open_value_streams=open_vs,
                open_targets=open_targets,
                planned_pis=planned_pis,
                planned_sprints=planned_sprints,
                planned_summary=planned_summary,
                earliest_due=earliest_due,
                max_open_age_days=max_open_age,
                work_state=work_state,
            )
        )

    findings.sort(
        key=lambda f: (
            -int(f.is_active_incident),
            -int(f.item.kev),
            -f.max_score,
            -f.overdue_count,
            -f.in_progress_count,
            -f.open_count,
            -SEVERITY_RANK.get(f.item.severity, 0),
            f.item.item_id,
        )
    )
    return findings


def finding_group_label(finding: ActiveFinding, group_by: str) -> str:
    """Return grouping label for an :class:`ActiveFinding`."""
    gb = (group_by or "type-kev").strip().lower()
    if gb in ("type-kev", "type_kev", "cve-kev", "cve_kev", "category"):
        return finding.category
    if gb in ("type", "item_type"):
        return finding.type_label
    if gb == "kev":
        return "KEV" if finding.item.kev else "Non-KEV"
    if gb in ("priority", "prio", "ssvc"):
        return finding.max_priority_label or finding.max_priority or "Unspecified"
    if gb == "severity":
        return finding.item.severity.upper() if finding.item.severity else "UNKNOWN"
    if gb in ("status", "work-state", "work_state", "workstatus"):
        return {"in_progress": "In Progress", "unpatched": "Unpatched", "closed": "Closed"}.get(
            finding.work_state,
            finding.work_state,
        )
    if gb == "pi":
        if finding.planned_pis:
            return finding.planned_pis[0]
        return "Closed (No PI)" if finding.open_count == 0 else "Unplanned"
    if gb == "team":
        return finding.open_teams[0] if finding.open_teams else (finding.item.owner_team or "Unassigned")
    if gb == "art":
        return finding.open_arts[0] if finding.open_arts else "Unassigned"
    if gb in ("value_stream", "value-stream", "vs"):
        return finding.open_value_streams[0] if finding.open_value_streams else "Unassigned"
    return "All Active Findings"


def group_active_findings(
    findings: Sequence[ActiveFinding],
    group_by: str = "type-kev",
) -> List[Tuple[str, List[ActiveFinding]]]:
    """Group :class:`ActiveFinding` items into deterministically ordered buckets."""
    gb = (group_by or "type-kev").strip().lower()
    if gb in ("", "none"):
        return [("All Active Findings", list(findings))]

    buckets: Dict[str, List[ActiveFinding]] = {}
    for f in findings:
        lbl = finding_group_label(f, gb)
        buckets.setdefault(lbl, []).append(f)

    if gb in ("type-kev", "type_kev", "cve-kev", "cve_kev", "category"):
        cat_order = {lbl: idx for idx, lbl in enumerate(CATEGORY_ORDER)}
        return sorted(buckets.items(), key=lambda kv: (cat_order.get(kv[0], 99), kv[0].lower()))
    if gb in ("type", "item_type"):
        type_order = {"Incident": 0, "CVE": 1, "Security Advisory": 2, "Bug Bounty": 3, "Risk": 4}
        return sorted(buckets.items(), key=lambda kv: (type_order.get(kv[0], 99), kv[0].lower()))
    if gb == "kev":
        kev_order = {"KEV": 0, "Non-KEV": 1}
        return sorted(buckets.items(), key=lambda kv: (kev_order.get(kv[0], 9), kv[0]))
    if gb in ("priority", "prio", "ssvc"):
        return sorted(
            buckets.items(),
            key=lambda kv: (-max(x.max_priority_rank for x in kv[1]), -max(x.max_score for x in kv[1]), kv[0].lower()),
        )
    if gb == "severity":
        ordered = [s.upper() for s in SEVERITIES if s.upper() in buckets]
        extra = [k for k in sorted(buckets) if k not in ordered]
        return [(k, buckets[k]) for k in (*ordered, *extra)]
    if gb in ("status", "work-state", "work_state", "workstatus"):
        st_order = {"In Progress": 0, "Unpatched": 1, "Closed": 2}
        return sorted(buckets.items(), key=lambda kv: (st_order.get(kv[0], 99), kv[0].lower()))
    return [(k, buckets[k]) for k in sorted(buckets, key=lambda x: (x.startswith("Un") or x.startswith("Closed"), x.lower()))]
