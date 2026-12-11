"""Timeline / Roadmap renderers (``doxtr-roadmap`` PlantUML Gantt + native inline SVG)."""

from __future__ import annotations

import copy
import datetime
import hashlib
import html
import inspect
import os
import warnings
from typing import Any, Dict, List, Optional, Sequence, Tuple

from docutils import nodes

from ..engine import group_exposures
from ..links import SecopsLinkResolver
from ..model import ResolvedExposure

_PLANTUML_FNAME_PREFIX = "plantuml-"
_PLANTUML_HASH_SEP = b"\0"


def can_use_roadmap_plantuml(app: Any) -> bool:
    """Return ``True`` when both ``doxtr_roadmap`` and ``sphinxcontrib.plantuml`` are usable."""
    if app is None:
        return False
    exts = getattr(getattr(app, "config", None), "extensions", None) or []
    if "sphinxcontrib.plantuml" not in exts:
        return False
    try:
        import doxtr_roadmap  # noqa: F401
        import sphinxcontrib.plantuml  # noqa: F401
    except ImportError:
        return False
    return True


def _exposure_to_dates(
    exp: ResolvedExposure,
    today: datetime.date,
) -> Tuple[datetime.date, datetime.date, str]:
    """Compute ``(start_date, end_date, semantic_color_expr)`` for a timeline bar."""
    raised = exp.item.raised_at or today

    if exp.state_bucket == "closed":
        start = exp.started_at or raised
        end = exp.resolved_at or start
        if end < start:
            end = start
        if end == start:
            end = start + datetime.timedelta(days=1)
        color = "dd:secondary" if exp.status == "not_applicable" else "dd:success"
        return start, end, color

    # Open item
    if exp.planned_window is not None:
        win_start, win_end = exp.planned_window
        start = exp.started_at or raised
        if start > win_end:
            start = win_start
        end = max(win_end, start + datetime.timedelta(days=1))
    else:
        start = exp.started_at or raised
        if exp.item.due_date is not None and exp.item.due_date > start:
            end = exp.item.due_date
        else:
            end = max(today, start) + datetime.timedelta(days=1)

    if exp.is_overdue:
        color = "dd:danger"
    elif exp.status == "in_progress":
        color = "dd:info"
    else:
        color = "dd:warning"
    return start, end, color


def _build_roadmap_items(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str,
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]],
    show_calendar_bands: bool,
    today: datetime.date,
    taxonomy: Any = None,
) -> Tuple[List[Tuple[str, List[Any]]], Optional[datetime.date], Optional[datetime.date]]:
    """Convert exposures and PI/sprint bands into ``doxtr_roadmap`` sections & TaskItems."""
    from doxtr_roadmap.csv_parser import TaskItem

    sections: List[Tuple[str, List[Any]]] = []
    all_starts: List[datetime.date] = []
    all_ends: List[datetime.date] = []
    used_pids: Dict[str, int] = {}

    def _next_pid(raw: str) -> str:
        cnt = used_pids.get(raw, 0) + 1
        used_pids[raw] = cnt
        return raw if cnt == 1 else f"{raw}__{cnt}"

    if show_calendar_bands and period_entries:
        cal_tasks: List[Any] = []
        seen_cal = set()
        for p_name, p_start, p_end, _sec in period_entries:
            key = (p_name, p_start, p_end)
            if key in seen_cal:
                continue
            seen_cal.add(key)
            pid = _next_pid(f"cal_{p_name}")
            cal_tasks.append(
                TaskItem(
                    name=p_name,
                    start=p_start.isoformat(),
                    end=p_end.isoformat(),
                    link="",
                    tags="",
                    is_subtask=False,
                    row_group="pi_calendar",
                    pid=pid,
                    color="dd:primary",
                )
            )
            all_starts.append(p_start)
            all_ends.append(p_end)
        if cal_tasks:
            sections.append(("PI & Sprint Windows", cal_tasks))

    grouped = group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    )
    for sec_name, group_exps in grouped:
        tasks: List[Any] = []
        for exp in group_exps:
            start, end, color_expr = _exposure_to_dates(exp, today)
            all_starts.append(start)
            all_ends.append(end)

            comp_suffix = f" ({exp.component})" if exp.component else ""
            if exp.state_bucket == "closed":
                ttf = f" {exp.time_to_fix_days}d" if exp.time_to_fix_days is not None else ""
                state_tag = f"[{exp.status}{ttf}]"
            elif exp.planned_pi or exp.planned_sprint:
                plan = exp.planned_sprint or exp.planned_pi
                state_tag = f"[OVERDUE {plan}]" if exp.is_overdue else f"[{plan}]"
            elif exp.planned_date is not None:
                state_tag = f"[{exp.planned_date.isoformat()}]"
            else:
                state_tag = "[UNPLANNED]"

            label = f"{exp.item.item_id} @ {exp.target.target_name}{comp_suffix} {state_tag}"
            pid = _next_pid(f"{exp.item.item_id}_{exp.target.target_id}_{exp.component}")
            link_cell = exp.item.url or exp.ticket or (exp.item.cve_ids[0] if exp.item.cve_ids else "")

            tasks.append(
                TaskItem(
                    name=label,
                    start=start.isoformat(),
                    end=end.isoformat(),
                    link=link_cell,
                    tags="",
                    is_subtask=False,
                    row_group=None,
                    pid=pid,
                    color=color_expr,
                )
            )
        if tasks:
            sections.append((sec_name, tasks))

    min_d = min(all_starts) if all_starts else None
    max_d = max(all_ends) if all_ends else None
    return sections, min_d, max_d


def _construct_plantuml_node(env: Any, puml_string: str, title: str) -> Tuple[Any, str]:
    import sphinxcontrib.plantuml as scp

    node = scp.plantuml("", uml=puml_string)
    node["_doxtr_image_themed"] = True
    node["alt"] = title
    relfn = env.doc2path(env.docname, base=None)
    node["incdir"] = os.path.dirname(relfn)
    node["filename"] = os.path.split(relfn)[1]

    key = hashlib.sha1()
    key.update(node["incdir"].encode("utf-8"))
    key.update(_PLANTUML_HASH_SEP)
    key.update(node["uml"].encode("utf-8"))
    png_name = f"{_PLANTUML_FNAME_PREFIX}{key.hexdigest()}.png"
    return node, png_name


def _mark_dark_ready(sphinx_app: Any, env: Any, png_name: str, *, epub_skip: bool = False) -> None:
    svg_name = f"{os.path.splitext(png_name)[0]}.svg"
    if sphinx_app is not None:
        try:
            from doxtr_pdf_layout_core import mark_image_dark_ready
            mark_image_dark_ready(sphinx_app, png_name)
        except Exception:
            pass
        if not epub_skip:
            try:
                from doxtr_theme_core import mark_image_native_handled
                mark_image_native_handled(sphinx_app, png_name, svg_name)
            except Exception:
                pass
    if epub_skip and env is not None:
        skip_set = set(getattr(env, "_doxtr_epub_image_skip", ()) or ())
        skip_set.add(png_name)
        skip_set.add(svg_name)
        env._doxtr_epub_image_skip = skip_set


def build_roadmap_puml_nodes(
    app: Any,
    env: Any,
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Roadmap",
    scale: str = "weekly",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    link_resolver: Optional[SecopsLinkResolver] = None,
    today: Optional[datetime.date] = None,
    caption: Optional[str] = None,
    taxonomy: Any = None,
) -> List[nodes.Node]:
    """Generate ``sphinxcontrib.plantuml`` Gantt chart node(s) via ``doxtr-roadmap``."""
    from doxtr_roadmap.color_resolver import ColorResolver
    from doxtr_roadmap.generator import generate_puml
    from doxtr_roadmap.theme_adapter import _theme_core_loaded, get_effective_style

    eff_today = today or datetime.date.today()
    items, min_start, max_end = _build_roadmap_items(
        exposures,
        group_by=group_by,
        period_entries=period_entries,
        show_calendar_bands=show_calendar_bands,
        today=eff_today,
        taxonomy=taxonomy,
    )

    if not items:
        p = nodes.paragraph(classes=["doxtr-secops-empty"])
        p += nodes.Text("No security findings matched the selected filters.")
        return [p]

    effective_config = get_effective_style(env.config)
    effective_config["clean_style"] = True
    frame_delta = effective_config.get("bar", {}).get("frame_brightness_delta", 30)
    color_resolver = ColorResolver.from_config(env.config, frame_delta).resolve

    resolver = link_resolver or SecopsLinkResolver(app)

    def _puml_link_cb(cell: str) -> Optional[Tuple[str, str]]:
        txt = (cell or "").strip()
        if not txt:
            return None
        direct = resolver.resolve_url_or_xlink(txt)
        if direct is not None:
            return direct
        if txt.upper().startswith("CVE-"):
            return resolver.resolve_cve(txt)
        return resolver.resolve_ticket(txt)

    project_start = min_start or eff_today
    puml_string = generate_puml(
        items=items,
        config=effective_config,
        project_start=project_start,
        project_end=max_end,
        scale=scale or "weekly",
        close_weekends=False,
        title=title or "Security Remediation Roadmap",
        link_resolver=_puml_link_cb,
        color_resolver=color_resolver,
    )

    node, png_name = _construct_plantuml_node(env, puml_string, title or "Security Remediation Roadmap")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        builder = getattr(app, "builder", None)
    bname = getattr(builder, "name", "") or ""
    raw_scheme = str(getattr(env.config, "doxtr_color_scheme", "auto") or "auto").strip().lower()
    is_dark_forced = raw_scheme == "dark" or bool(getattr(env.config, "doxtr_dark_mode", False))
    supports_force_dark = (
        "force_dark" in inspect.signature(get_effective_style).parameters
        and "force_dark" in inspect.signature(ColorResolver.from_config).parameters
    )
    try:
        from doxtr_theme_core import should_emit_dual_theme_images
    except ImportError:
        should_emit_dual_theme_images = None  # type: ignore[assignment]

    if should_emit_dual_theme_images is not None:
        auto_dual = (
            should_emit_dual_theme_images(builder, env.config)
            and _theme_core_loaded(env.config)
            and supports_force_dark
        )
    else:
        auto_dual = (
            bname.lower().startswith("epub")
            and hasattr(env.config, "doxtr_epub_dark_images")
            and bool(getattr(env.config, "doxtr_epub_dark_images", True))
            and raw_scheme == "auto"
            and not is_dark_forced
            and _theme_core_loaded(env.config)
            and supports_force_dark
        )

    if auto_dual:
        dark_cfg = copy.deepcopy(get_effective_style(env.config, force_dark=True))
        dark_cfg["clean_style"] = True
        dark_delta = dark_cfg.get("bar", {}).get("frame_brightness_delta", 30)
        dark_color_res = ColorResolver.from_config(env.config, dark_delta, force_dark=True).resolve
        puml_dark = generate_puml(
            items=items,
            config=dark_cfg,
            project_start=project_start,
            project_end=max_end,
            scale=scale or "weekly",
            close_weekends=False,
            title=title or "Security Remediation Roadmap",
            link_resolver=_puml_link_cb,
            color_resolver=dark_color_res,
        )
        dark_node, dark_png = _construct_plantuml_node(
            env, puml_dark, title or "Security Remediation Roadmap"
        )
        node["classes"] = list(node.get("classes", [])) + ["doxtr-img-light"]
        dark_node["classes"] = list(dark_node.get("classes", [])) + ["doxtr-img-dark"]
        _mark_dark_ready(app, env, png_name, epub_skip=True)
        _mark_dark_ready(app, env, dark_png, epub_skip=True)
        diagram_nodes: List[nodes.Node] = [node, dark_node]
    else:
        _mark_dark_ready(app, env, png_name, epub_skip=False)
        bfmt = str(getattr(builder, "format", "") or "").lower()
        if bname.lower().startswith(("html", "epub")) or bfmt == "html":
            node["classes"] = list(node.get("classes", [])) + ["doxtr-no-dark"]
        diagram_nodes = [node]

    if caption:
        fig = nodes.figure("", *diagram_nodes)
        fig += nodes.caption(caption, caption)
        return [fig]
    return diagram_nodes


def render_timeline_svg(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    palette_ctx: Dict[str, Any],
    today: Optional[datetime.date] = None,
    epub: bool = False,
    use_css_vars: Optional[bool] = None,
    taxonomy: Any = None,
) -> str:
    """Render an offline inline SVG remediation timeline with PI/sprint background bands."""
    from .summary import _svg_color

    eff_today = today or datetime.date.today()
    pal = palette_ctx["palette"]
    eff_css_vars = (not epub) if use_css_vars is None else bool(use_css_vars)

    c_bg = _svg_color(pal, "surface", "#F8FAFC", use_css_vars=eff_css_vars)
    c_border = _svg_color(pal, "border", "#CBD5E1", use_css_vars=eff_css_vars)
    c_text = _svg_color(pal, "text", "#0F172A", use_css_vars=eff_css_vars)
    c_muted = _svg_color(pal, "text_muted", "#475569", use_css_vars=eff_css_vars)
    c_band_a = _svg_color(pal, "surface_alt", "#EEF2F7", use_css_vars=eff_css_vars)
    c_primary = _svg_color(pal, "primary", "#183060", use_css_vars=eff_css_vars)
    c_success = _svg_color(pal, "success", "#15803D", use_css_vars=eff_css_vars)
    c_warning = _svg_color(pal, "warning", "#D97706", use_css_vars=eff_css_vars)
    c_danger = _svg_color(pal, "danger", "#DC2626", use_css_vars=eff_css_vars)
    c_info = _svg_color(pal, "info", "#0284C7", use_css_vars=eff_css_vars)

    if not exposures:
        empty_style = "" if eff_css_vars else f' style="color:{c_muted};"'
        return (
            f'<div class="doxtr-secops-empty"{empty_style}>'
            "No security findings matched the selected filters.</div>"
        )

    bar_rows: List[Tuple[str, ResolvedExposure, datetime.date, datetime.date, str]] = []
    min_d = eff_today
    max_d = eff_today

    grouped = group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    )
    for sec_name, group_items in grouped:
        for exp in group_items:
            s_d, e_d, c_expr = _exposure_to_dates(exp, eff_today)
            min_d = min(min_d, s_d)
            max_d = max(max_d, e_d)
            if exp.item.due_date:
                min_d = min(min_d, exp.item.due_date)
                max_d = max(max_d, exp.item.due_date)
            color_map = {
                "dd:success": c_success,
                "dd:warning": c_warning,
                "dd:danger": c_danger,
                "dd:info": c_info,
                "dd:secondary": c_muted,
            }
            bar_rows.append((sec_name, exp, s_d, e_d, color_map.get(c_expr, c_primary)))

    relevant_bands = [
        (n, s, e, sec)
        for n, s, e, sec in period_entries
        if e >= min_d - datetime.timedelta(days=14) and s <= max_d + datetime.timedelta(days=14)
    ]
    if show_calendar_bands:
        for _n, s, e, _sec in relevant_bands:
            min_d = min(min_d, s)
            max_d = max(max_d, e)

    pad_left = 240
    pad_right = 30
    chart_w = 620
    width = pad_left + chart_w + pad_right
    header_h = 54
    row_h = 26
    total_span = max(1, (max_d - min_d).days)

    def _x_for(d: datetime.date) -> float:
        return pad_left + ((d - min_d).days / total_span) * chart_w

    # Build ordered list with group headers
    display_lines: List[Tuple[str, Any]] = []
    cur_sec = None
    for sec_name, exp, s_d, e_d, col in bar_rows:
        if sec_name != cur_sec:
            cur_sec = sec_name
            display_lines.append(("section", sec_name))
        display_lines.append(("bar", (exp, s_d, e_d, col)))

    height = header_h + len(display_lines) * row_h + 24

    svg: List[str] = [
        f'<div class="doxtr-secops-timeline-wrap">',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="{html.escape(title, quote=True)}" '
        f'class="doxtr-secops-timeline-svg">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="6" fill="{c_bg}" stroke="{c_border}" />',
        f'<text x="12" y="22" font-size="13" font-weight="700" fill="{c_text}">{html.escape(title)}</text>',
    ]

    # PI / Sprint shaded bands
    if show_calendar_bands:
        for b_idx, (b_name, b_start, b_end, _sec) in enumerate(relevant_bands):
            bx1 = max(float(pad_left), _x_for(b_start))
            bx2 = min(float(pad_left + chart_w), _x_for(b_end))
            if bx2 <= bx1:
                continue
            if b_idx % 2 == 0:
                svg.append(
                    f'<rect x="{bx1:.1f}" y="{header_h}" width="{bx2 - bx1:.1f}" '
                    f'height="{height - header_h - 14}" fill="{c_band_a}" opacity="0.55" />'
                )
            svg.append(
                f'<line x1="{bx1:.1f}" y1="{header_h - 10}" x2="{bx1:.1f}" y2="{height - 14}" '
                f'stroke="{c_border}" stroke-dasharray="3,3" />'
            )
            mid_x = (bx1 + bx2) / 2.0
            svg.append(
                f'<text x="{mid_x:.1f}" y="{header_h - 14}" font-size="9.5" text-anchor="middle" '
                f'fill="{c_muted}">{html.escape(b_name[:16])}</text>'
            )

    # Axis line & start/end date ticks
    svg.append(
        f'<line x1="{pad_left}" y1="{header_h}" x2="{pad_left + chart_w}" y2="{header_h}" stroke="{c_border}" />'
    )
    svg.append(
        f'<text x="{pad_left}" y="{header_h - 3}" font-size="9.5" fill="{c_muted}">{min_d.isoformat()}</text>'
    )
    svg.append(
        f'<text x="{pad_left + chart_w}" y="{header_h - 3}" font-size="9.5" text-anchor="end" '
        f'fill="{c_muted}">{max_d.isoformat()}</text>'
    )

    # Today vertical marker
    tx = _x_for(eff_today)
    svg.append(
        f'<line x1="{tx:.1f}" y1="{header_h}" x2="{tx:.1f}" y2="{height - 12}" '
        f'stroke="{c_danger}" stroke-width="1.5" stroke-dasharray="4,2" />'
    )
    svg.append(
        f'<text x="{tx + 3:.1f}" y="{header_h + 11}" font-size="9" font-weight="700" '
        f'fill="{c_danger}">Today ({eff_today.isoformat()})</text>'
    )

    for idx, (kind, payload) in enumerate(display_lines):
        y = header_h + idx * row_h
        if kind == "section":
            svg.append(
                f'<text x="12" y="{y + 18}" font-size="11" font-weight="700" '
                f'fill="{c_primary}">{html.escape(str(payload)[:32])}</text>'
            )
            continue

        exp, s_d, e_d, col = payload
        x1 = _x_for(s_d)
        x2 = max(x1 + 6.0, _x_for(e_d))
        row_label = f"{exp.item.item_id} ({exp.target.target_name})"
        if len(row_label) > 30:
            row_label = row_label[:27] + "..."
        svg.append(
            f'<text x="16" y="{y + 17}" font-size="10.5" fill="{c_text}">{html.escape(row_label)}</text>'
        )
        svg.append(
            f'<rect x="{x1:.1f}" y="{y + 6}" width="{x2 - x1:.1f}" height="14" rx="3" fill="{col}" />'
        )
        if exp.item.raised_at is not None:
            rx = _x_for(exp.item.raised_at)
            svg.append(
                f'<circle cx="{rx:.1f}" cy="{y + 13}" r="3" fill="{c_text}" />'
            )
        if exp.item.due_date is not None:
            dx = _x_for(exp.item.due_date)
            svg.append(
                f'<line x1="{dx:.1f}" y1="{y + 4}" x2="{dx:.1f}" y2="{y + 22}" '
                f'stroke="{c_danger}" stroke-width="1.5" />'
            )
        badge = (
            f"{exp.time_to_fix_days}d"
            if exp.state_bucket == "closed" and exp.time_to_fix_days is not None
            else (exp.planned_sprint or exp.planned_pi or exp.status)
        )
        svg.append(
            f'<text x="{min(width - 8, x2 + 4):.1f}" y="{y + 17}" font-size="9.5" '
            f'fill="{c_muted}">{html.escape(str(badge))}</text>'
        )

    svg.append("</svg>")
    if not epub:
        svg.append(
            '<div class="doxtr-secops-timeline-legend">'
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-closed"></span>Closed</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-progress"></span>In Progress</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-unpatched"></span>Unpatched</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-overdue"></span>Overdue</span>'
            "</div>"
        )
    svg.append("</div>")
    return "\n".join(svg)


def render_timeline_latex(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    taxonomy: Any = None,
) -> str:
    """Render a compact LaTeX schedule table fallback when PlantUML is unavailable."""
    from .summary import _latex_escape

    lines: List[str] = ["\\begin{quote}"]
    if title:
        lines.append(f"\\textbf{{{_latex_escape(title)}}}\\\\[4pt]")
    lines.extend([
        r"\begin{tabular}{lllll}",
        r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Group} & "
        r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Finding @ Target} & "
        r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Raised} & "
        r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Resolved / Planned} & "
        r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Status} \\",
    ])
    for sec_name, grp in group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    ):
        for exp in grp:
            target_win = (
                exp.resolved_at.isoformat()
                if exp.resolved_at is not None
                else (exp.planned_label or (exp.item.due_date.isoformat() if exp.item.due_date else "Unplanned"))
            )
            lines.append(
                f"{_latex_escape(sec_name)} & "
                f"{_latex_escape(exp.item.item_id)} @ {_latex_escape(exp.target.target_name)} & "
                f"{_latex_escape(exp.item.raised_at.isoformat() if exp.item.raised_at else '-')} & "
                f"{_latex_escape(target_win)} & "
                f"{_latex_escape(exp.status)} \\\\"
            )
    lines.extend([r"\end{tabular}", r"\end{quote}"])
    return "\n".join(lines)


def build_timeline_docutils_nodes(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    taxonomy: Any = None,
) -> List[nodes.Node]:
    """Build a pure docutils schedule table for Confluence / plain-text builders."""
    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))
    if not exposures:
        p = nodes.paragraph()
        p += nodes.Text("No security findings matched the selected filters.")
        out.append(p)
        return out

    headers = ("Group", "Item", "Target", "Raised", "Resolved / Planned", "Status", "TTF (d)")
    tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-timeline-docutils-table"])
    tg = nodes.tgroup(cols=len(headers))
    tbl += tg
    for _ in headers:
        tg += nodes.colspec(colwidth=14)
    thead = nodes.thead()
    hr = nodes.row()
    for h in headers:
        e = nodes.entry()
        e += nodes.paragraph("", h)
        hr += e
    thead += hr
    tg += thead

    tbody = nodes.tbody()
    for sec_name, grp in group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    ):
        for exp in grp:
            r = nodes.row()
            win_txt = (
                exp.resolved_at.isoformat()
                if exp.resolved_at is not None
                else (exp.planned_label or (exp.item.due_date.isoformat() if exp.item.due_date else "Unplanned"))
            )
            vals = (
                sec_name,
                exp.item.item_id,
                exp.target.target_name,
                exp.item.raised_at.isoformat() if exp.item.raised_at else "-",
                win_txt,
                exp.status,
                str(exp.time_to_fix_days) if exp.time_to_fix_days is not None else "-",
            )
            for v in vals:
                e = nodes.entry()
                e += nodes.paragraph("", v)
                r += e
            tbody += r
    tg += tbody
    out.append(tbl)
    return out
