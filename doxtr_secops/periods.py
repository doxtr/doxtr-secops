"""doxtr-roadmap / doxtr-data-core PI & sprint calendar resolution for ``doxtr-secops``."""

from __future__ import annotations

import datetime
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from doxtr_data_core import get_merged_period_config
from doxtr_data_core.periods import (
    _NAME_COL_ALIASES,
    PeriodExprError,
    ResolutionContext,
    Window,
    _find_col_index,
    _invoke_calendar_loader,
    _resolve_calendar_file,
    build_period_name_index,
    default_calendar_loader,
    make_resolution_context,
    resolve_period_token,
    unmerge_table,
)

_SPRINT_KIND_RE = re.compile(r"(?:^|[^a-z])(?:sprints?|iterations?)(?:$|[^a-z])")
_PI_KIND_RE = re.compile(r"(?:^|[^a-z])(?:pis?|program[\s_-]+increments?)(?:$|[^a-z])")
_ROW_GROUP_COL_ALIASES: Tuple[str, ...] = ("row_group", "rowgroup", "group", "kind", "role")


def classify_period_kind(label: Optional[str]) -> str:
    """Normalize a calendar key, explicit kind/role, section, or row_group to ``"pi"``, ``"sprint"``, or ``""``."""
    low = (label or "").strip().lower()
    if not low:
        return ""
    if _SPRINT_KIND_RE.search(low):
        return "sprint"
    if _PI_KIND_RE.search(low):
        return "pi"
    return ""


def _load_row_group_map(abspath: str, spec_dict: Dict[str, Any]) -> Dict[str, str]:
    """Read optional ``row_group`` / ``kind`` metadata keyed by normalized period name."""
    try:
        from doxtr_data_core.readers import load_table_from_file

        model = load_table_from_file(
            abspath,
            format=spec_dict.get("format", "auto"),
            sheet=spec_dict.get("sheet"),
            cell_range=spec_dict.get("cell_range"),
            header_rows=spec_dict.get("header_rows"),
            evaluate_formulas=spec_dict.get("evaluate_formulas", True),
        )
        if model.has_merges:
            model = unmerge_table(model, "repeat")
        if not model.headers and model.rows and spec_dict.get("header_rows") is None:
            first_row = model.rows.pop(0)
            first_row.is_header = True
            for cell in first_row.cells:
                cell.is_header = True
            model.headers.append(first_row)
        if not model.rows:
            return {}
        headers = model.header_names
        name_idx = _find_col_index(
            headers,
            spec_dict.get("name_column"),
            (*_NAME_COL_ALIASES, "label"),
            required=False,
            label="name",
        )
        group_idx = _find_col_index(
            headers,
            None,
            _ROW_GROUP_COL_ALIASES,
            required=False,
            label="row_group",
        )
        if name_idx is None or group_idx is None:
            return {}
        mapping: Dict[str, str] = {}
        for row in model.rows:
            cells = row.cells
            if name_idx >= len(cells) or group_idx >= len(cells):
                continue
            r_name = (cells[name_idx].raw or "").strip().lower()
            r_group = (cells[group_idx].raw or "").strip()
            if r_name and r_group:
                mapping[r_name] = r_group
        return mapping
    except Exception:
        return {}


def _merge_secops_period_config(
    config: Any,
    extra_calendars: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Merge ``doxtr_*``, ``doxtr_roadmap_*``, and ``doxtr_secops_*`` calendar settings."""
    base = get_merged_period_config(config, prefix="doxtr_roadmap_")
    secops = get_merged_period_config(config, prefix="doxtr_secops_")

    merged_cals = dict(extra_calendars or {})
    merged_cals.update(base["period_calendars"])
    merged_cals.update(secops["period_calendars"])

    merged_opts = dict(base["period_calendars_options"])
    merged_opts.update(secops["period_calendars_options"])

    merged_hooks = list(secops["period_resolver_hooks"])
    for hook in base["period_resolver_hooks"]:
        if hook not in merged_hooks:
            merged_hooks.append(hook)

    bdays = secops["business_days"] if secops["business_days"] is not None else base["business_days"]

    return {
        "period_calendars": merged_cals,
        "period_calendars_options": merged_opts,
        "period_resolver_hooks": merged_hooks,
        "business_days": bdays,
    }


def collect_calendar_entries(
    ctx: ResolutionContext,
    *,
    warn: Optional[Callable[[str], None]] = None,
) -> List[Tuple[str, datetime.date, datetime.date, str]]:
    """Collect all ``(name, start, end, section)`` rows from configured calendars."""
    calendars = (ctx.config or {}).get("period_calendars") or {}
    loader = ctx.load_calendar or default_calendar_loader
    entries: List[Tuple[str, datetime.date, datetime.date, str]] = []
    seen_targets = set()

    for key, spec in calendars.items():
        spec_dict = {"file": spec} if isinstance(spec, str) else (dict(spec) if isinstance(spec, dict) else {})
        spec_file = spec_dict.get("file")
        if not spec_file:
            continue
        raw_explicit = str(spec_dict.get("kind") or spec_dict.get("role") or "").strip()
        explicit_kind = (classify_period_kind(raw_explicit) or raw_explicit.lower()) if raw_explicit else ""
        abspath = os.path.abspath(_resolve_calendar_file(spec_file, ctx))
        target_key = (
            abspath,
            str(spec_dict.get("sheet") or ""),
            str(spec_dict.get("cell_range") or ""),
            str(spec_dict.get("section") or ""),
            explicit_kind,
        )
        if target_key in seen_targets:
            continue
        seen_targets.add(target_key)

        if ctx.note_dependency is not None:
            ctx.note_dependency(abspath)
        try:
            rows = _invoke_calendar_loader(loader, abspath, spec_dict)
        except Exception as exc:
            if warn is not None:
                warn(f"[doxtr-secops] could not load period calendar {key!r} ({spec_file!r}): {exc}")
            continue

        section = spec_dict.get("section")
        want = section.strip().lower() if section else None
        key_kind = classify_period_kind(str(key or ""))
        has_section_filter = want is not None
        row_group_map: Optional[Dict[str, str]] = None

        for row in rows:
            r_name, r_start, r_end = row[0], row[1], row[2]
            r_sec = str(row[3]).strip() if len(row) > 3 and row[3] is not None else ""
            if want is not None and r_sec.lower() != want:
                continue
            r_group = str(row[4]).strip() if len(row) > 4 and row[4] is not None else ""

            if explicit_kind:
                norm_kind = explicit_kind
            else:
                sec_kind = classify_period_kind(r_sec)
                if has_section_filter:
                    norm_kind = key_kind or sec_kind
                else:
                    norm_kind = sec_kind
                if not norm_kind:
                    if not r_group and loader is default_calendar_loader:
                        if row_group_map is None:
                            row_group_map = _load_row_group_map(abspath, spec_dict)
                        r_group = row_group_map.get((r_name or "").strip().lower(), "")
                    norm_kind = classify_period_kind(r_group)
                if not norm_kind and not has_section_filter:
                    norm_kind = key_kind

            entries.append((r_name, r_start, r_end, norm_kind or r_sec))

    return entries


def build_secops_period_context(
    config: Any,
    *,
    srcdir: Optional[str] = None,
    docdir: Optional[str] = None,
    today: Optional[datetime.date] = None,
    extra_calendars: Optional[Dict[str, Any]] = None,
    note_dependency: Optional[Callable[[str], None]] = None,
    warn: Optional[Callable[[str], None]] = None,
) -> Tuple[ResolutionContext, Dict[str, Window], List[Tuple[str, datetime.date, datetime.date, str]]]:
    """Return ``(ResolutionContext, name_index, calendar_entries)`` for PI/sprint lookups."""
    merged_cfg = _merge_secops_period_config(config, extra_calendars=extra_calendars)
    ctx = make_resolution_context(
        today=today or datetime.date.today(),
        config=merged_cfg,
        srcdir=srcdir,
        docdir=docdir,
        note_dependency=note_dependency,
    )
    name_index = build_period_name_index(ctx, warn=warn)
    entries = collect_calendar_entries(ctx, warn=warn)
    for r_name, r_start, r_end, _sec in entries:
        key = (r_name or "").strip().lower()
        if not key:
            continue
        if key in name_index:
            ps, pe = name_index[key]
            name_index[key] = (min(ps, r_start), max(pe, r_end))
        else:
            name_index[key] = (r_start, r_end)
    return ctx, name_index, entries


def _lookup_token(
    token: str,
    ctx: Optional[ResolutionContext],
    name_index: Dict[str, Window],
    warn: Optional[Callable[[str], None]] = None,
) -> Optional[Window]:
    clean = (token or "").strip()
    if not clean:
        return None
    if clean.startswith("@"):
        clean = clean[1:].strip()
    hit = name_index.get(clean.lower())
    if hit is not None:
        return hit
    if ctx is not None:
        try:
            hit = resolve_period_token(clean, ctx, warn=warn)
        except PeriodExprError:
            hit = None
    return hit


def resolve_planned_window(
    planned_pi: str,
    planned_sprint: str,
    planned_date: Optional[datetime.date],
    *,
    ctx: Optional[ResolutionContext] = None,
    name_index: Optional[Dict[str, Window]] = None,
    warn: Optional[Callable[[str], None]] = None,
) -> Tuple[Optional[Window], str, List[str]]:
    """Resolve ``planned_pi``, ``planned_sprint``, and ``planned_date`` to a date window.

    Returns ``(window, source_kind, unresolved_tokens)`` where ``source_kind`` is
    ``"sprint"``, ``"pi"``, ``"date"``, or ``""``.
    """
    idx = name_index or {}
    pi = (planned_pi or "").strip()
    sprint = (planned_sprint or "").strip()
    unresolved: List[str] = []

    if sprint:
        candidates = [sprint]
        if pi:
            candidates.extend([f"{pi}-{sprint}", f"{pi}/{sprint}", f"{pi} {sprint}"])
        for cand in candidates:
            w = _lookup_token(cand, ctx, idx, warn=warn)
            if w is not None:
                return w, "sprint", unresolved
        unresolved.append(sprint)

    if pi:
        w = _lookup_token(pi, ctx, idx, warn=warn)
        if w is not None:
            return w, "pi", unresolved
        unresolved.append(pi)

    if planned_date is not None:
        return (planned_date, planned_date), "date", unresolved

    return None, "", unresolved
