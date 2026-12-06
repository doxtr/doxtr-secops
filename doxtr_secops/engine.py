"""Core exposure evaluation, validation, filtering, grouping, sorting, and metrics."""

from __future__ import annotations

import datetime
import math
import re
import statistics
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from doxtr_data_core.periods import ResolutionContext, Window
from doxtr_data_core.query import QueryError, evaluate_query, safe_match

from .loader import LoadedTables
from .model import (
    ALL_STATUSES,
    CLOSED_STATUSES,
    CVE_ID_RE,
    ITEM_TYPES,
    OPEN_STATUSES,
    REMEDIATION_TYPES,
    SEVERITIES,
    SEVERITY_RANK,
    GroupMetrics,
    ItemRecord,
    RemediationRecord,
    ResolvedExposure,
    SecopsDataset,
    SummaryMetrics,
    TargetRecord,
    ValidationIssue,
)
from .periods import resolve_planned_window
from .versions import version_matches_expression


def _validate_target(target: TargetRecord, issues: List[ValidationIssue]) -> None:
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
    if not target.environment:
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
    if target.criticality and target.criticality not in SEVERITIES:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="invalid_criticality",
                message=f"Target {target.target_id!r} has unrecognized criticality {target.criticality!r}.",
                source=target.source,
                row_number=target.row_number,
                target_id=target.target_id,
            )
        )


def _validate_item(item: ItemRecord, issues: List[ValidationIssue]) -> None:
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
    )


def build_dataset(
    loaded: LoadedTables,
    *,
    today: Optional[datetime.date] = None,
    grace_days: int = 14,
    period_ctx: Optional[ResolutionContext] = None,
    period_index: Optional[Dict[str, Window]] = None,
    period_entries: Optional[List[Tuple[str, datetime.date, datetime.date, str]]] = None,
) -> SecopsDataset:
    """Validate records, deduplicate remediations, synthesize implied exposures, and evaluate metrics."""
    eff_today = today or datetime.date.today()
    issues: List[ValidationIssue] = list(loaded.issues)
    p_index = period_index or {}
    calendars_configured = bool(((period_ctx.config if period_ctx else None) or {}).get("period_calendars"))

    targets_by_id: Dict[str, TargetRecord] = {}
    for target in loaded.targets:
        _validate_target(target, issues)
        targets_by_id[target.target_id] = target

    items_by_id: Dict[str, ItemRecord] = {}
    for item in loaded.items:
        _validate_item(item, issues)
        items_by_id[item.item_id] = item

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

        rkey = rem.key
        if rkey in deduped_rems:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="duplicate_remediation_key",
                    message=(
                        f"Duplicate remediation key {rkey!r}; keeping last row (line {rem.row_number})."
                    ),
                    source=rem.source,
                    row_number=rem.row_number,
                    item_id=rem.item_id,
                    target_id=rem.target_id,
                )
            )
        deduped_rems[rkey] = rem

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


def _parse_bool_filter(raw: Optional[str]) -> Optional[bool]:
    if raw is None or not str(raw).strip():
        return None
    low = str(raw).strip().lower()
    if low in ("true", "yes", "1", "only"):
        return True
    if low in ("false", "no", "0", "exclude"):
        return False
    return None


def _exposure_query_namespace(exp: ResolvedExposure) -> Dict[str, Any]:
    return {
        "item_id": exp.item.item_id,
        "item_type": exp.item.item_type,
        "type": exp.item.item_type,
        "title": exp.item.title,
        "severity": exp.item.severity,
        "target_id": exp.target.target_id,
        "target_name": exp.target.target_name,
        "team": exp.target.team,
        "department": exp.target.department,
        "environment": exp.target.environment,
        "env": exp.target.environment,
        "criticality": exp.target.criticality,
        "component": exp.component,
        "detected_version": exp.detected_version or "",
        "status": exp.status,
        "state": exp.state_bucket,
        "is_implied": exp.is_implied,
        "is_overdue": exp.is_overdue,
        "is_unplanned": exp.is_unplanned,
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
) -> List[ResolvedExposure]:
    """Filter exposures by directive options and optional restricted AST ``:query:``."""
    flt = filters or {}
    kev_flag = _parse_bool_filter(flt.get("kev"))
    overdue_flag = _parse_bool_filter(flt.get("overdue"))
    implied_flag = _parse_bool_filter(flt.get("implied"))

    out: List[ResolvedExposure] = []
    for exp in exposures:
        if flt.get("type") and not _matches_token_filter([exp.item.item_type], flt["type"] or ""):
            continue
        if flt.get("state"):
            # Matches either bucket ('open'/'closed') OR explicit remediation status
            if not _matches_token_filter([exp.state_bucket, exp.status], flt["state"] or ""):
                continue
        if flt.get("team") and not _matches_token_filter([exp.target.team], flt["team"] or ""):
            continue
        if flt.get("department") and not _matches_token_filter([exp.target.department], flt["department"] or ""):
            continue
        if flt.get("env") and not _matches_token_filter([exp.target.environment], flt["env"] or ""):
            continue
        if flt.get("component"):
            comp_candidates = [exp.component] + [c.name for c in exp.target.components]
            if not _matches_token_filter(comp_candidates, flt["component"] or ""):
                continue
        if flt.get("target") and not _matches_token_filter(
            [exp.target.target_id, exp.target.target_name], flt["target"] or ""
        ):
            continue
        if flt.get("severity") and not _matches_token_filter([exp.item.severity], flt["severity"] or ""):
            continue
        if flt.get("pi") and not _matches_token_filter([exp.planned_pi], flt["pi"] or ""):
            continue
        if flt.get("sprint") and not _matches_token_filter([exp.planned_sprint], flt["sprint"] or ""):
            continue
        if flt.get("cve"):
            if not _matches_token_filter(list(exp.item.cve_ids) + [exp.item.item_id], flt["cve"] or ""):
                continue
        if kev_flag is not None and exp.item.kev != kev_flag:
            continue
        if overdue_flag is not None and exp.is_overdue != overdue_flag:
            continue
        if implied_flag is not None and exp.is_implied != implied_flag:
            continue
        if query_expr:
            ns = _exposure_query_namespace(exp)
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
) -> List[ResolvedExposure]:
    """Sort exposures deterministically by severity/state/date or explicit ``:sort:`` fields."""
    if not sort_by:
        return sorted(
            exposures,
            key=lambda e: (
                0 if e.state_bucket == "open" else 1,
                -SEVERITY_RANK.get(e.item.severity, 0),
                -(e.item.cvss_score or 0.0),
                e.item.raised_at or datetime.date.max,
                e.item.item_id,
                e.target.target_id,
                e.component,
            ),
        )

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
            if fn == "severity":
                return SEVERITY_RANK.get(exp.item.severity, 0)
            if fn in ("ttf", "time_to_fix", "time_to_fix_days"):
                return exp.time_to_fix_days if exp.time_to_fix_days is not None else -1
            if fn == "cvss":
                return exp.item.cvss_score if exp.item.cvss_score is not None else -1.0
            if fn == "raised_at":
                return exp.item.raised_at or datetime.date.min
            if fn == "resolved_at":
                return exp.resolved_at or datetime.date.min
            if fn == "due_date":
                return exp.item.due_date or datetime.date.max
            if fn == "team":
                return exp.target.team.lower()
            if fn in ("target", "target_name"):
                return exp.target.target_name.lower()
            if fn == "item_id":
                return exp.item.item_id.lower()
            if fn == "status":
                return exp.status
            if fn == "state":
                return exp.state_bucket
            if fn == "env":
                return exp.target.environment.lower()
            return str(getattr(exp, fn, "")).lower()

        result.sort(key=_key, reverse=desc)
    return result


def group_label_for(exp: ResolvedExposure, group_by: str) -> str:
    """Return the grouping key label for *exp* according to *group_by*."""
    gb = (group_by or "none").strip().lower()
    if gb == "team":
        return exp.target.team or "Unassigned"
    if gb == "department":
        return exp.target.department or "Unassigned"
    if gb == "target":
        return f"{exp.target.target_name} ({exp.target.target_id})"
    if gb == "item":
        return f"{exp.item.item_id}: {exp.item.title}"
    if gb == "severity":
        return exp.item.severity.upper() if exp.item.severity else "UNKNOWN"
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
        return exp.target.environment or "Unspecified"
    if gb in ("type", "item_type"):
        return exp.item.item_type or "unknown"
    return "All Findings"


def group_exposures(
    exposures: Sequence[ResolvedExposure],
    group_by: str = "none",
) -> List[Tuple[str, List[ResolvedExposure]]]:
    """Group *exposures* preserving meaningful order."""
    gb = (group_by or "none").strip().lower()
    if gb in ("", "none"):
        return [("All Findings", list(exposures))]

    buckets: Dict[str, List[ResolvedExposure]] = {}
    for exp in exposures:
        label = group_label_for(exp, gb)
        buckets.setdefault(label, []).append(exp)

    if gb == "severity":
        ordered = [s.upper() for s in SEVERITIES if s.upper() in buckets]
        extra = [k for k in sorted(buckets) if k not in ordered]
        return [(k, buckets[k]) for k in (*ordered, *extra)]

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
) -> SummaryMetrics:
    """Compute overall and per-group remediation metrics."""
    overall = _compute_group_metrics("Overall", exposures)
    gb = (group_by or "team").strip().lower()
    if gb in ("", "none"):
        groups = [overall]
    else:
        grouped = group_exposures(exposures, group_by=gb)
        groups = [_compute_group_metrics(label, items) for label, items in grouped]
    return SummaryMetrics(overall=overall, group_by=gb, groups=groups)
